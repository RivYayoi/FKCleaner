#include "core/rule_loader.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"
#include "scanner/file_scanner.h"
#include "scan/special_handlers.h"
#include "backup/registry_backup.h"
#include "cleaner/file_cleaner.h"
#include "cleaner/quarantine.h"
#include "registry/registry_scan.h"
#include "registry/registry_fix.h"
#include "startup/startup_scan.h"

#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <fcntl.h>
#include <io.h>
#include <string>
#include <vector>

int RunGui(HINSTANCE hInst, int nCmdShow, const std::wstring& rulesDir);

namespace {

bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    bool elevated = GetTokenInformation(token, TokenElevation, &el, sz, &sz) && el.TokenIsElevated;
    CloseHandle(token);
    return elevated;
}

std::wstring ExeDir() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return cm::GetDirectoryPart(buf);
}

std::wstring FindRulesDir() {
    std::vector<std::wstring> cands = {
        cm::JoinPath(ExeDir(), L"rules"),
        cm::JoinPath(ExeDir(), L"..\\rules"),
        L"rules",
    };
    for (const auto& c : cands) {
        if (cm::FileExists(cm::JoinPath(c, L"system.ini"))) return c;
    }
    return cands[0];
}

std::wstring NowHuman() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[64];
    swprintf_s(buf, L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool WriteReport(const std::wstring& path, const cm::ScanResult& res) {
    FILE* f = _wfopen(path.c_str(), L"wb");
    if (!f) return false;
    std::string s = "{\n";
    s += "  \"generated\": \"" + cm::ToUtf8(NowHuman()) + "\",\n";
    s += "  \"totalBytes\": " + std::to_string(res.totalBytes) + ",\n";
    s += "  \"categories\": [\n";
    for (size_t i = 0; i < res.categories.size(); ++i) {
        const auto& c = res.categories[i];
        s += "    {\"categoryId\":" + std::to_string(c.categoryId) +
             ",\"group\":\"" + cm::ToUtf8(c.group) + "\",\"itemCount\":" + std::to_string(c.itemCount) +
             ",\"bytes\":" + std::to_string(c.bytes) + "}";
        if (i + 1 < res.categories.size()) s += ",";
        s += "\n";
    }
    s += "  ],\n  \"items\": [\n";
    for (size_t i = 0; i < res.items.size(); ++i) {
        const auto& it = res.items[i];
        std::string esc;
        for (char ch : cm::ToUtf8(it.path)) {
            if (ch == '\\' || ch == '"') esc.push_back('\\');
            esc.push_back(ch);
        }
        s += "    {\"path\":\"" + esc + "\",\"size\":" + std::to_string(it.size) +
             ",\"rule\":\"" + cm::ToUtf8(it.ruleId) + "\",\"categoryId\":" + std::to_string(it.categoryId) + "}";
        if (i + 1 < res.items.size()) s += ",";
        s += "\n";
    }
    s += "  ]\n}\n";
    fwrite(s.data(), 1, s.size(), f);
    fclose(f);
    return true;
}

std::vector<int> ParseCategories(const std::wstring& v, bool& all) {
    std::vector<int> out;
    all = cm::EqualsI(v, L"all") || v.empty();
    if (all) return out;
    for (const auto& p : cm::Split(v, L',')) {
        std::wstring t = cm::Trim(p);
        if (!t.empty()) out.push_back(_wtoi(t.c_str()));
    }
    return out;
}

void PrintUsage() {
    fwprintf(stdout,
        L"FKCleaner 6.13 规则引擎\n"
        L"  FKCleaner.exe --analyze --category all|id,... [--report report.json] [--include-downloads]\n"
        L"  FKCleaner.exe --clean --category <id,...> --yes [--quarantine|--no-quarantine] [--recycle] [--include-downloads]\n"
        L"  FKCleaner.exe --registry --scan [--report report.json]\n"
        L"  FKCleaner.exe --registry --backup [--scope all|user|system] [--backup-dir <dir>]\n"
        L"  FKCleaner.exe --registry --restore --file <hiv|reg> --scope <HKCU|HKLM\\\\SOFTWARE|...>\n"
        L"  FKCleaner.exe --registry --restore --dir <备份目录>\n"
        L"  FKCleaner.exe --registry --fix --backup <dir> [--quarantine]\n"
        L"  FKCleaner.exe --startup --scan\n"
        L"  FKCleaner.exe --startup --enable|--disable --name <名称> [--source <来源>] [--all]\n"
        L"  FKCleaner.exe --startup --delete --name <名称> [--source <来源>] [--backup <dir>] [--quarantine] [--all]\n"
        L"  FKCleaner.exe --restore --quarantine <id>\n"
        L"退出码: 0 成功, 1 部分失败, 2 参数错误, 3 需要管理员, 4 备份失败已中止\n");
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    // 控制台统一 UTF-8，避免中文被转成问号或粘成一行
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_U8TEXT);
    _setmode(_fileno(stderr), _O_U8TEXT);

    cm::Logger::Instance().Init(L"");
    cm::Logger::Instance().Info(L"启动 FKCleaner CLI");

    if (argc <= 1) {
        HINSTANCE inst = GetModuleHandleW(nullptr);
        return RunGui(inst, SW_SHOW, FindRulesDir());
    }

    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i) args.push_back(argv[i]);

    auto has = [&](const wchar_t* f) {
        for (const auto& a : args) if (cm::EqualsI(a, f)) return true;
        return false;
    };
    auto valueOf = [&](const wchar_t* f) -> std::wstring {
        for (size_t i = 0; i + 1 < args.size(); ++i)
            if (cm::EqualsI(args[i], f)) return args[i + 1];
        return std::wstring();
    };

    std::wstring rulesDir = FindRulesDir();
    cm::RuleSet rules;
    std::wstring err;
    if (!cm::LoadRules(rulesDir, rules, err)) {
        fwprintf(stderr, L"%s\n", err.c_str());
        return 2;
    }

    if (has(L"--help") || has(L"-h")) { PrintUsage(); return 0; }

    if (has(L"--restore") && !has(L"--registry")) {
        std::wstring id = valueOf(L"--quarantine");
        if (id.empty()) { PrintUsage(); return 2; }
        int restored = 0, failed = 0;
        if (!cm::Quarantine::Restore(id, err, restored, failed)) {
            fwprintf(stderr, L"还原失败: %s (成功 %d, 失败 %d)\n", err.c_str(), restored, failed);
            return 1;
        }
        fwprintf(stdout, L"还原完成: 成功 %d, 失败 %d\n", restored, failed);
        return failed ? 1 : 0;
    }

    bool allCats = true;
    std::vector<int> cats = ParseCategories(valueOf(L"--category"), allCats);

    if (has(L"--analyze")) {
        cm::FileScanner scanner(rules, !has(L"--include-downloads"));
        cm::ScanResult res = scanner.Scan(cats, nullptr, true);
        fwprintf(stdout, L"分析完成: 分类 %zu, 条目 %zu, 可释放 %s\n",
                 res.categories.size(), res.items.size(), cm::FormatSize(res.totalBytes).c_str());
        for (const auto& c : res.categories)
            fwprintf(stdout, L"  [%d] %-24s 条目 %5d  %s\n", c.categoryId, c.group.c_str(),
                     c.itemCount, cm::FormatSize(c.bytes).c_str());
        std::wstring rep = valueOf(L"--report");
        if (!rep.empty() && WriteReport(rep, res))
            fwprintf(stdout, L"报告: %s\n", rep.c_str());
        return 0;
    }

    if (has(L"--clean")) {
        if (!has(L"--yes")) { fwprintf(stderr, L"缺少 --yes\n"); return 2; }
        bool needAdmin = false;
        cm::FileScanner scanner(rules, !has(L"--include-downloads"));
        cm::ScanResult res = scanner.Scan(cats, nullptr, true);
        for (const auto& it : res.items) {
            for (const auto& r : rules.fileRules) {
                if (r.id == it.ruleId && r.requiresAdmin) { needAdmin = true; break; }
            }
        }
        if (needAdmin && !IsElevated()) {
            fwprintf(stderr, L"需要管理员权限\n");
            return 3;
        }
        cm::Quarantine q;
        cm::Quarantine* qp = nullptr;
        bool useQ = !has(L"--no-quarantine");
        if (useQ) {
            if (!q.Begin(err)) { fwprintf(stderr, L"%s\n", err.c_str()); return 4; }
            qp = &q;
        }
        cm::CleanOptions opt;
        opt.useQuarantine = useQ;
        opt.recycleBin = has(L"--recycle");
        opt.delayIfLocked = true;
        cm::CleanReport rep = cm::CleanItems(res.items, opt, qp);

        // 文件清理规则附带的注册表项
        if (!rep.aborted) {
            std::wstring backupDir = qp ? q.Root() : cm::JoinPath(cm::Quarantine::BaseDir(), L"regbackup");
            CreateDirectoryW(backupDir.c_str(), nullptr);
            for (const auto& r : rules.fileRules) {
                if (!cats.empty() && std::find(cats.begin(), cats.end(), r.categoryId) == cats.end()) continue;
                for (const auto& rk : r.registryKeys) {
                    std::wstring e2;
                    if (!cm::CleanRuleRegistryKey(rk, backupDir, qp, e2))
                        rep.errors.push_back(L"注册表项清理失败: " + rk + L" " + e2);
                }
                for (const auto& sk : r.specialKeys) {
                    std::vector<cm::FileKeySpec> sf;
                    std::vector<std::wstring> sregs;
                    std::vector<cm::SpecialAction> sacts;
                    if (!cm::ExpandSpecialKey(sk, sf, sregs, sacts)) continue;
                    for (const auto& rk : sregs) {
                        std::wstring e2;
                        if (!cm::CleanRuleRegistryKey(rk, backupDir, qp, e2))
                            rep.errors.push_back(L"特殊注册表项清理失败: " + rk + L" " + e2);
                    }
                }
            }
            // SpecialKey 自定义动作（剪贴板、DNS、回收站、擦除、环境变量、下载目录）
            for (const auto& a : cm::CollectSpecialActions(rules.fileRules, cats)) {
                std::wstring ae;
                if (!cm::RunSpecialAction(a, ae))
                    rep.errors.push_back(L"特殊动作失败: " + ae);
            }
        }
        if (qp && !rep.aborted) {
            if (!q.Commit(err)) {
                fwprintf(stderr, L"隔离清单写入失败: %s\n", err.c_str());
                return 4;
            }
        }
        fwprintf(stdout, L"清理完成: 删除 %d, 失败 %d, 重启删除 %d, 释放 %s\n",
                 rep.deleted, rep.failed, rep.scheduled, cm::FormatSize(rep.bytes).c_str());
        if (qp) fwprintf(stdout, L"隔离区 ID: %s\n", q.Id().c_str());
        for (const auto& e : rep.errors) fwprintf(stderr, L"  %s\n", e.c_str());
        if (rep.aborted) return 4;
        return rep.failed ? 1 : 0;
    }

    if (has(L"--registry")) {
        if (has(L"--backup") && !has(L"--fix")) {
            std::wstring base = valueOf(L"--backup-dir");
            if (base.empty()) base = cm::ExpandEnv(L"%ProgramData%\\FKCleaner\\Backups\\registry");
            std::wstring scopeArg = valueOf(L"--scope");
            std::vector<std::wstring> scopes;
            if (cm::EqualsI(scopeArg, L"user")) scopes = { L"HKCU" };
            else if (cm::EqualsI(scopeArg, L"system"))
                scopes = { L"HKLM\\SOFTWARE", L"HKLM\\SYSTEM", L"HKLM\\SAM", L"HKLM\\SECURITY" };
            else scopes = cm::DefaultBackupScopes();

            cm::RegistryBackupResult br = cm::CreateRegistryBackup(base, scopes);
            for (const auto& e : br.entries)
                fwprintf(stdout, L"  已备份 %s -> %s (%llu 字节, %s)\n", e.scope.c_str(),
                         e.file.c_str(), e.bytes, e.sha256.c_str());
            for (const auto& e : br.errors) fwprintf(stderr, L"  %s\n", e.c_str());
            if (br.entries.empty()) {
                fwprintf(stderr, L"注册表备份失败\n");
                return br.needAdmin ? 3 : 4;
            }
            fwprintf(stdout, L"备份目录: %s\n", br.dir.c_str());
            return br.errors.empty() ? 0 : 1;
        }
        if (has(L"--restore")) {
            std::wstring dir = valueOf(L"--dir");
            if (!dir.empty()) {
                cm::RegistryRestoreResult r = cm::RestoreRegistrySnapshot(dir);
                for (const auto& e : r.errors) fwprintf(stderr, L"  %s\n", e.c_str());
                fwprintf(stdout, L"还原完成：成功 %d，失败 %d\n", r.restored, r.failed);
                return r.failed == 0 ? 0 : 1;
            }
            std::wstring file = valueOf(L"--file");
            std::wstring scope = valueOf(L"--scope");
            if (file.empty() || scope.empty()) {
                fwprintf(stderr, L"用法: --registry --restore --file <hiv> --scope <HKCU|HKLM\\\\SOFTWARE|...>\n");
                return 2;
            }
            if (!cm::FileExists(file)) {
                fwprintf(stderr, L"备份文件不存在: %s\n", file.c_str());
                return 1;
            }
            if (!cm::EndsWithI(file, L".reg") && !IsElevated()) {
                fwprintf(stderr, L"还原 .hiv 需要管理员权限\n");
                return 3;
            }
            std::wstring e2;
            if (!cm::RestoreRegistryBackup(file, scope, e2)) {
                fwprintf(stderr, L"%s\n", e2.c_str());
                return 1;
            }
            fwprintf(stdout, L"已还原 %s -> %s\n", file.c_str(), scope.c_str());
            return 0;
        }
        if (has(L"--scan")) {
            cm::RegistryScanner rs(rules);
            cm::RegScanResult res = rs.Scan({}, nullptr);
            fwprintf(stdout, L"注册表扫描完成: 问题 %zu, 检查键 %d\n", res.issues.size(), res.scannedKeys);
            for (const auto& i : res.issues)
                fwprintf(stdout, L"  [%s] %s\\%s | %s\n", i.ruleName.c_str(), i.hive.c_str(),
                         i.keyPath.c_str(), i.description.c_str());
            std::wstring rep = valueOf(L"--report");
            if (!rep.empty()) {
                FILE* f = _wfopen(rep.c_str(), L"wb");
                if (f) {
                    std::string s = "{\"issues\":[";
                    for (size_t k = 0; k < res.issues.size(); ++k) {
                        const auto& i2 = res.issues[k];
                        s += "{\"rule\":\"" + cm::ToUtf8(i2.ruleId) + "\",\"key\":\"" +
                             cm::ToUtf8(i2.hive + L"\\" + i2.keyPath) + "\",\"value\":\"" +
                             cm::ToUtf8(i2.valueName) + "\",\"desc\":\"" + cm::ToUtf8(i2.description) + "\"}";
                        if (k + 1 < res.issues.size()) s += ",";
                    }
                    s += "]}";
                    fwrite(s.data(), 1, s.size(), f);
                    fclose(f);
                }
            }
            return 0;
        }
        if (has(L"--fix")) {
            if (!IsElevated()) { fwprintf(stderr, L"需要管理员权限\n"); return 3; }
            std::wstring backup = valueOf(L"--backup");
            if (backup.empty()) backup = cm::JoinPath(cm::Quarantine::BaseDir(), L"regbackup");
            CreateDirectoryW(backup.c_str(), nullptr);
            cm::RegistryScanner rs(rules);
            cm::RegScanResult res = rs.Scan({}, nullptr);
            cm::Quarantine q;
            cm::Quarantine* qp = nullptr;
            if (has(L"--quarantine")) {
                if (!q.Begin(err)) { fwprintf(stderr, L"%s\n", err.c_str()); return 4; }
                qp = &q;
            }
            cm::FixReport fr = cm::FixRegistryIssues(res.issues, backup, qp);
            if (qp && !fr.aborted) q.Commit(err);
            fwprintf(stdout, L"注册表修复: 成功 %d, 失败 %d%s\n", fr.fixed, fr.failed,
                     fr.aborted ? L" (备份失败已中止)" : L"");
            for (const auto& e : fr.errors) fwprintf(stderr, L"  %s\n", e.c_str());
            if (fr.aborted) return 4;
            return fr.failed ? 1 : 0;
        }
        PrintUsage();
        return 2;
    }

    if (has(L"--startup")) {
        cm::StartupScanResult res = cm::ScanStartup(nullptr);
        const bool action = has(L"--enable") || has(L"--disable") || has(L"--delete");
        if (!action) {
            fwprintf(stdout, L"启动项: %zu\n", res.entries.size());
            for (const auto& e : res.entries) {
                fwprintf(stdout, L"  [%s/%s%s%s] %s -> %s\n", e.source.c_str(), e.hive.c_str(),
                         e.enabled ? L"" : L",已禁用",
                         (e.targetPath.empty() || e.targetExists) ? L"" : L",目标缺失",
                         e.name.c_str(), e.command.c_str());
            }
            return 0;
        }
        std::wstring name = valueOf(L"--name");
        if (name.empty()) { fwprintf(stderr, L"缺少 --name\n"); PrintUsage(); return 2; }
        std::wstring src = valueOf(L"--source");
        std::vector<const cm::StartupEntry*> hits;
        for (const auto& e : res.entries)
            if (cm::EqualsI(e.name, name) && (src.empty() || cm::EqualsI(e.source, src)))
                hits.push_back(&e);
        if (hits.empty()) {
            fwprintf(stderr, L"未找到启动项: %s\n", name.c_str());
            return 1;
        }
        if (hits.size() > 1 && !has(L"--all")) {
            fwprintf(stderr, L"匹配到多个启动项，请加 --source 或 --all:\n");
            for (const auto* e : hits)
                fwprintf(stderr, L"  [%s/%s] %s\n", e->source.c_str(), e->hive.c_str(), e->name.c_str());
            return 2;
        }
        const bool del = has(L"--delete");
        std::wstring backup = valueOf(L"--backup");
        if (backup.empty())
            backup = cm::ExpandEnv(L"%ProgramData%\\FKCleaner\\Backups\\startup");
        cm::Quarantine q;
        cm::Quarantine* qp = nullptr;
        if (del && has(L"--quarantine")) {
            if (!q.Begin(err)) { fwprintf(stderr, L"%s\n", err.c_str()); return 4; }
            qp = &q;
        }
        int fail = 0;
        for (const auto* e : hits) {
            std::wstring e2;
            bool ok = del ? cm::DeleteStartupEntry(*e, backup, qp, e2)
                          : cm::SetStartupEnabled(*e, has(L"--enable"), e2);
            if (!ok) {
                ++fail;
                fwprintf(stderr, L"  失败 %s: %s\n", e->name.c_str(), e2.c_str());
            } else {
                fwprintf(stdout, L"  %s %s [%s]\n",
                         del ? L"已删除" : (has(L"--enable") ? L"已启用" : L"已禁用"),
                         e->name.c_str(), e->source.c_str());
            }
        }
        if (del && qp && fail == 0) q.Commit(err);
        return fail ? 1 : 0;
    }

    PrintUsage();
    return 2;
}
