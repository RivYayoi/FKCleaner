#include "core/rule_loader.h"
#include "core/ini.h"
#include "core/path_util.h"
#include "core/text.h"

#include <windows.h>
#include <set>
#include <vector>

namespace cm {

namespace {

std::wstring GroupName(int langSec) {
    switch (langSec) {
    case 3001: return L"Internet Explorer";
    case 3002: return L"Windows Explorer";
    case 3003: return L"System";
    case 3004: return L"Advanced";
    case 3005: return L"Microsoft Edge";
    case 3006: return L"Edge Chromium";
    case 3007: return L"Windows Downloads";
    case 3501: return L"Registry";
    default: break;
    }
    wchar_t buf[32];
    swprintf_s(buf, L"Apps/%d", langSec);
    return buf;
}

bool PathNeedsAdmin(const std::wstring& expandedPath) {
    return IsAdminPath(expandedPath);
}

std::vector<std::wstring> CollectPrefixed(const IniSection& s, const std::wstring& prefix) {
    std::vector<std::wstring> out;
    for (const auto& kv : s.keys) {
        if (StartsWithI(kv.name, prefix)) out.push_back(kv.value);
    }
    return out;
}

int ToInt(const std::wstring& v) {
    return v.empty() ? 0 : _wtoi(v.c_str());
}

bool LoadFileIni(const std::wstring& path, const std::wstring& sourceTag, RuleSet& out,
                 std::set<std::wstring>& usedIds) {
    IniFile ini;
    if (!ini.LoadFromFile(path)) return false;
    for (const auto& s : ini.Sections()) {
        if (EqualsI(s.name, L"Global")) {
            int rev = ToInt(s.Get(L"Revision"));
            if (sourceTag == L"system" && rev) out.systemRevision = rev;
            continue;
        }
        FileRule r;
        r.source = sourceTag;
        r.name = s.name;
        r.binaryId = ToInt(s.Get(L"ID"));
        r.categoryId = ToInt(s.Get(L"LangSecRef"));
        r.langRef = ToInt(s.Get(L"LangRef"));
        r.group = GroupName(r.categoryId);
        r.id = (sourceTag == L"system" ? L"win." : L"app.") + FormatUInt(static_cast<uint64_t>(r.binaryId));
        // 原始 INI 存在重复 ID（如 Real Player / Real Player Cloud 同为 2034），报告用 ID 需唯一
        std::wstring baseId = r.id;
        int dup = 2;
        while (!usedIds.insert(r.id).second) {
            r.id = baseId + L"-" + FormatUInt(static_cast<uint64_t>(dup));
            ++dup;
        }
        r.defaultChecked = EqualsI(s.Get(L"Default"), L"True");

        for (const auto& kv : s.Numbered(L"FileKey")) {
            FileKeySpec spec = ParseFileKeySpec(kv.second);
            if (!spec.path.empty()) {
                r.includes.push_back(spec);
                if (spec.removeSelf) r.requiresAdmin = r.requiresAdmin || PathNeedsAdmin(spec.path);
                if (PathNeedsAdmin(spec.path)) r.requiresAdmin = true;
            }
        }
        for (const auto& kv : s.Numbered(L"ExcludeKey")) {
            FileKeySpec spec = ParseFileKeySpec(kv.second);
            if (!spec.path.empty()) r.excludes.push_back(spec);
        }
        for (const auto& kv : s.Numbered(L"RegKey")) {
            r.registryKeys.push_back(kv.second);
            if (StartsWithI(kv.second, L"HKLM") || StartsWithI(kv.second, L"HKCR") ||
                StartsWithI(kv.second, L"HKEY_LOCAL_MACHINE") || StartsWithI(kv.second, L"HKEY_CLASSES_ROOT"))
                r.requiresAdmin = true;
        }
        for (const auto& kv : s.Numbered(L"SpecialKey")) r.specialKeys.push_back(kv.second);
        for (const auto& kv : s.keys) {
            const std::wstring& k = kv.name;
            if (EqualsI(k, L"DetectOS")) r.detectOs.push_back(kv.value);
            else if (EqualsI(k, L"SpecialDetect")) r.specialDetect.push_back(kv.value);
            else if (EqualsI(k, L"WarningRef")) r.warnings.push_back(kv.value);
            else if (StartsWithI(k, L"DetectFile")) r.detectFiles.push_back(kv.value);
            else if (StartsWithI(k, L"Detect")) r.detect.push_back(kv.value);
        }
        if (!r.warnings.empty()) r.risk = L"medium";
        out.fileRules.push_back(r);
    }
    return true;
}

bool LoadRegistryIni(const std::wstring& path, RuleSet& out) {
    IniFile ini;
    if (!ini.LoadFromFile(path)) return false;
    for (const auto& s : ini.Sections()) {
        if (EqualsI(s.name, L"Global")) {
            int rev = ToInt(s.Get(L"Revision"));
            if (rev) out.registryRevision = rev;
            continue;
        }
        RegRule r;
        r.name = s.name;
        r.binaryId = ToInt(s.Get(L"ID"));
        r.categoryId = ToInt(s.Get(L"LangSecRef"));
        r.langRef = ToInt(s.Get(L"LangRef"));
        r.group = GroupName(r.categoryId);
        r.validator = s.Get(L"SpecialKey1");
        r.defaultChecked = EqualsI(s.Get(L"Default"), L"True");
        r.risk = L"medium";
        r.requiresAdmin = true;
        std::wstring v = r.validator;
        for (wchar_t& c : v) c = LowerCh(c);
        r.id = L"reg." + v;
        out.regRules.push_back(r);
    }
    return true;
}

} // namespace

FileKeySpec ParseFileKeySpec(const std::wstring& raw) {
    FileKeySpec spec;
    spec.raw = raw;
    std::vector<std::wstring> parts = Split(raw, L'|');
    if (!parts.empty()) spec.path = Trim(parts[0]);
    if (parts.size() > 1) spec.mask = Trim(parts[1]);
    if (spec.mask.empty()) spec.mask = L"*";
    for (size_t i = 2; i < parts.size(); ++i) {
        std::wstring f = Trim(parts[i]);
        if (f.empty()) continue;
        spec.flags.push_back(f);
        if (EqualsI(f, L"RECURSE")) spec.recurse = true;
        else if (EqualsI(f, L"REMOVESELF")) spec.removeSelf = true;
    }
    return spec;
}

bool LoadRules(const std::wstring& rulesDir, RuleSet& out, std::wstring& err) {
    out = RuleSet();
    bool any = false;
    std::set<std::wstring> usedIds;
    any |= LoadFileIni(JoinPath(rulesDir, L"system.ini"), L"system", out, usedIds);
    any |= LoadFileIni(JoinPath(rulesDir, L"apps.ini"), L"apps", out, usedIds);
    any |= LoadRegistryIni(JoinPath(rulesDir, L"registry.ini"), out);
    if (!any) {
        err = L"未找到规则文件: " + rulesDir + L"\\system.ini|apps.ini|registry.ini";
        return false;
    }
    // 保护清单：所有排除项 + 明确系统关键目录
    for (const auto& r : out.fileRules) {
        for (const auto& e : r.excludes) {
            out.protect.push_back(ProtectEntry{ e.raw, r.source, r.name, L"exclude-rule" });
        }
    }
    const wchar_t* critical[] = {
        L"%SystemRoot%", L"%SystemRoot%\\System32", L"%SystemRoot%\\SysWOW64",
        L"%SystemRoot%\\WinSxS", L"%ProgramFiles%", L"%ProgramFiles(x86)%",
        L"%SystemDrive%\\System Volume Information"
    };
    for (const wchar_t* c : critical)
        out.protect.push_back(ProtectEntry{ c, L"system", L"*", L"system-critical" });
    return true;
}

} // namespace cm
