// Win32 外壳：左侧导航 + 分页列表 + 底部状态/进度
#include "core/rule_loader.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"
#include "scanner/file_scanner.h"
#include "cleaner/file_cleaner.h"
#include "cleaner/quarantine.h"
#include "registry/registry_scan.h"
#include "registry/registry_fix.h"
#include "startup/startup_scan.h"
#include "backup/registry_backup.h"

#include <windows.h>
#include <windowsx.h>
#include <shellapi.h>
#include <shlobj.h>
#include <commctrl.h>
#include <atomic>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "comctl32.lib")

namespace {

constexpr int IDI_APPICON = 101;
constexpr int ID_NAV = 1000;
constexpr int ID_LIST = 1001;
constexpr int ID_STATUS = 1002;
constexpr int ID_PROGRESS = 1003;
constexpr int ID_BTN1 = 1010;
constexpr int ID_BTN2 = 1011;
constexpr int ID_BTN3 = 1012;
constexpr int ID_BTN4 = 1013;

constexpr UINT WM_SCAN_DONE = WM_APP + 1;
constexpr UINT WM_REG_DONE = WM_APP + 2;
constexpr UINT WM_STARTUP_DONE = WM_APP + 3;
constexpr UINT WM_BACKUP_DONE = WM_APP + 4;
constexpr UINT WM_FIX_DONE = WM_APP + 5;
constexpr UINT WM_CLEAN_DONE = WM_APP + 6;
constexpr UINT WM_RESTORE_DONE = WM_APP + 7;

struct CleanOutcome {
    int deleted = 0;
    int failed = 0;
    unsigned long long bytes = 0;
    bool aborted = false;
    std::wstring quarantineId;
};

enum class Page { Clean = 0, Registry = 1, Startup = 2, Backup = 3 };

HWND g_nav = nullptr;
HWND g_list = nullptr;
HWND g_status = nullptr;
HWND g_progress = nullptr;
HWND g_btns[4] = {};
HFONT g_font = nullptr;

std::wstring g_rulesDir;
cm::RuleSet g_rules;
cm::ScanResult g_lastScan;
std::vector<cm::RegIssue> g_regIssues;
std::vector<cm::StartupEntry> g_startup;
Page g_page = Page::Clean;
bool g_loaded = false;

std::atomic<bool> g_scanRunning{ false };
std::atomic<bool> g_regRunning{ false };
std::atomic<bool> g_startupRunning{ false };
std::atomic<bool> g_backupRunning{ false };
std::atomic<bool> g_fixRunning{ false };
std::atomic<bool> g_cleanRunning{ false };
std::atomic<bool> g_restoreRunning{ false };

void EnsureRules() {
    if (g_loaded) return;
    std::wstring err;
    if (!cm::LoadRules(g_rulesDir, g_rules, err))
        MessageBoxW(nullptr, err.c_str(), L"规则加载失败", MB_ICONERROR);
    g_loaded = true;
}

void Busy(bool on) {
    if (!g_progress) return;
    ShowWindow(g_progress, on ? SW_SHOW : SW_HIDE);
    if (on) SendMessageW(g_progress, PBM_SETMARQUEE, TRUE, 40);
}

void SetColumns(const std::vector<std::pair<const wchar_t*, int>>& cols) {
    ListView_DeleteAllItems(g_list);
    while (ListView_DeleteColumn(g_list, 0)) {}
    LVCOLUMNW c{};
    c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    int i = 0;
    for (const auto& col : cols) {
        c.pszText = const_cast<wchar_t*>(col.first);
        c.cx = col.second;
        c.iSubItem = i++;
        ListView_InsertColumn(g_list, c.iSubItem, &c);
    }
}

void AddRow(int idx, const std::vector<std::wstring>& cells) {
    LVITEMW it{};
    it.mask = LVIF_TEXT;
    it.iItem = idx;
    it.pszText = const_cast<wchar_t*>(cells.empty() ? L"" : cells[0].c_str());
    ListView_InsertItem(g_list, &it);
    for (size_t i = 1; i < cells.size(); ++i)
        ListView_SetItemText(g_list, idx, static_cast<int>(i), const_cast<wchar_t*>(cells[i].c_str()));
}

void SetStatus(const std::wstring& text) { SetWindowTextW(g_status, text.c_str()); }

void ConfigureButtons(const wchar_t* t1, const wchar_t* t2, const wchar_t* t3, const wchar_t* t4) {
    const wchar_t* texts[4] = { t1, t2, t3, t4 };
    for (int i = 0; i < 4; ++i) {
        if (texts[i] && *texts[i]) {
            SetWindowTextW(g_btns[i], texts[i]);
            ShowWindow(g_btns[i], SW_SHOW);
            EnableWindow(g_btns[i], TRUE);
        } else {
            ShowWindow(g_btns[i], SW_HIDE);
        }
    }
}

void PopulateClean() {
    SetColumns({ { L"分类", 150 }, { L"路径", 520 }, { L"大小", 100 }, { L"规则", 180 } });
    int row = 0;
    for (const auto& it : g_lastScan.items)
        AddRow(row++, { it.group, it.path, cm::FormatSize(it.size), it.ruleName });
    wchar_t buf[256];
    swprintf_s(buf, L"清理：条目 %zu，可释放 %s", g_lastScan.items.size(),
               cm::FormatSize(g_lastScan.totalBytes).c_str());
    SetStatus(buf);
}

void PopulateRegistry() {
    SetColumns({ { L"分类", 150 }, { L"注册表键", 430 }, { L"值", 180 }, { L"说明", 300 } });
    int row = 0;
    for (const auto& i : g_regIssues)
        AddRow(row++, { i.ruleName, i.hive + L"\\" + i.keyPath, i.valueName, i.description });
    wchar_t buf[128];
    swprintf_s(buf, L"注册表：问题 %zu（双击用 regedit 定位）", g_regIssues.size());
    SetStatus(buf);
}

void PopulateStartup() {
    SetColumns({ { L"来源", 150 }, { L"名称", 280 }, { L"状态", 120 }, { L"命令", 430 } });
    int row = 0;
    for (const auto& e : g_startup) {
        std::wstring st = e.enabled ? L"启用" : L"禁用";
        if (!e.targetPath.empty() && !e.targetExists) st += L" · 目标缺失";
        AddRow(row++, { e.source + L"/" + e.hive, e.name, st, e.command });
    }
    wchar_t buf[128];
    swprintf_s(buf, L"启动项：%zu（双击打开位置）", g_startup.size());
    SetStatus(buf);
}

std::wstring BackupBaseDir() { return cm::ExpandEnv(L"%ProgramData%\\FKCleaner\\Backups\\registry"); }

void PopulateBackups() {
    SetColumns({ { L"时间", 200 }, { L"备份目录", 700 } });
    std::wstring base = BackupBaseDir();
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(cm::JoinPath(base, L"*").c_str(), &fd);
    int row = 0;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            AddRow(row++, { fd.cFileName, cm::JoinPath(base, fd.cFileName) });
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    wchar_t buf[128];
    swprintf_s(buf, L"注册表备份：%d 个快照", row);
    SetStatus(buf);
}

void StartRegistryScan(HWND hwnd) {
    EnsureRules();
    if (g_regRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在扫描注册表...");
    std::thread([hwnd]() {
        auto* res = new cm::RegScanResult(cm::RegistryScanner(g_rules).Scan({}, nullptr));
        PostMessageW(hwnd, WM_REG_DONE, 0, reinterpret_cast<LPARAM>(res));
    }).detach();
}

void StartStartupScan(HWND hwnd) {
    if (g_startupRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在枚举启动项...");
    std::thread([hwnd]() {
        auto* res = new cm::StartupScanResult(cm::ScanStartup(nullptr));
        PostMessageW(hwnd, WM_STARTUP_DONE, 0, reinterpret_cast<LPARAM>(res));
    }).detach();
}

void StartAnalyze(HWND hwnd) {
    EnsureRules();
    if (g_scanRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在分析...");
    std::thread([hwnd]() {
        cm::FileScanner scanner(g_rules, true);
        auto* res = new cm::ScanResult(scanner.Scan({}, nullptr, true));
        PostMessageW(hwnd, WM_SCAN_DONE, 0, reinterpret_cast<LPARAM>(res));
    }).detach();
}

void DoClean(HWND hwnd) {
    if (g_lastScan.items.empty()) {
        MessageBoxW(hwnd, L"请先分析", L"清理", MB_ICONINFORMATION);
        return;
    }
    wchar_t q[256];
    swprintf_s(q, L"确认清理 %zu 项并写入隔离区？", g_lastScan.items.size());
    if (MessageBoxW(hwnd, q, L"清理", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    if (g_cleanRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在清理...");
    cm::ScanResult snapshot = g_lastScan;
    std::thread([hwnd, snapshot]() {
        auto* out = new CleanOutcome();
        cm::Quarantine qq;
        std::wstring err;
        if (!qq.Begin(err)) {
            out->aborted = true;
        } else {
            cm::CleanOptions opt;
            opt.useQuarantine = true;
            cm::CleanReport rep = cm::CleanItems(snapshot.items, opt, &qq);
            if (!rep.aborted) qq.Commit(err);
            out->deleted = rep.deleted;
            out->failed = rep.failed;
            out->bytes = rep.bytes;
            out->aborted = rep.aborted;
            out->quarantineId = qq.Id();
        }
        PostMessageW(hwnd, WM_CLEAN_DONE, 0, reinterpret_cast<LPARAM>(out));
    }).detach();
}

void DoFixSelected(HWND hwnd) {
    std::vector<cm::RegIssue> sel;
    int idx = -1;
    while ((idx = ListView_GetNextItem(g_list, idx, LVNI_SELECTED)) != -1)
        if (idx < static_cast<int>(g_regIssues.size())) sel.push_back(g_regIssues[idx]);
    if (sel.empty()) {
        MessageBoxW(hwnd, L"请先选择要修复的项", L"修复", MB_ICONINFORMATION);
        return;
    }
    if (MessageBoxW(hwnd, L"确认修复所选注册表项？修复前会自动导出备份。", L"修复",
                    MB_YESNO | MB_ICONQUESTION) != IDYES)
        return;
    if (g_fixRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在修复注册表...");
    std::thread([hwnd, sel]() {
        cm::FixReport rep = cm::FixRegistryIssues(
            sel, cm::JoinPath(cm::ExpandEnv(L"%ProgramData%\\FKCleaner\\Backups\\regfix"), cm::NowStamp()), nullptr);
        PostMessageW(hwnd, WM_FIX_DONE, 0, reinterpret_cast<LPARAM>(new cm::FixReport(rep)));
    }).detach();
}

void DoBackupRegistry(HWND hwnd) {
    if (g_backupRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在备份注册表，请稍候...");
    std::thread([hwnd]() {
        auto* r = new cm::RegistryBackupResult(cm::CreateRegistryBackup(BackupBaseDir(), cm::DefaultBackupScopes()));
        PostMessageW(hwnd, WM_BACKUP_DONE, 0, reinterpret_cast<LPARAM>(r));
    }).detach();
}

void DoRestoreSelected(HWND hwnd) {
    int idx = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (idx < 0) {
        MessageBoxW(hwnd, L"请先选择一个备份快照", L"注册表还原", MB_ICONINFORMATION);
        return;
    }
    wchar_t path[1024]{};
    ListView_GetItemText(g_list, idx, 1, path, 1024);
    if (!path[0]) return;
    if (MessageBoxW(hwnd, L"用该快照覆盖当前注册表对应分支？", L"注册表还原",
                    MB_YESNO | MB_ICONWARNING) != IDYES)
        return;
    if (g_restoreRunning.exchange(true)) return;
    Busy(true);
    SetStatus(L"正在还原注册表...");
    std::wstring dir = path;
    std::thread([hwnd, dir]() {
        auto* r = new cm::RegistryRestoreResult(cm::RestoreRegistrySnapshot(dir));
        PostMessageW(hwnd, WM_RESTORE_DONE, 0, reinterpret_cast<LPARAM>(r));
    }).detach();
}

void OpenBackupDir(HWND hwnd) {
    std::wstring dir = BackupBaseDir();
    SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    HINSTANCE r = ShellExecuteW(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) <= 32)
        MessageBoxW(hwnd, L"无法打开备份目录", L"注册表备份", MB_ICONERROR);
    PopulateBackups();
}

void StartupSelectedAction(HWND hwnd, int cmd) {
    int idx = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (idx < 0 || idx >= static_cast<int>(g_startup.size())) {
        MessageBoxW(hwnd, L"请先选择一个启动项", L"启动项", MB_ICONINFORMATION);
        return;
    }
    const cm::StartupEntry e = g_startup[idx];
    std::wstring err;
    bool ok = false;
    if (cmd == 1) ok = cm::SetStartupEnabled(e, true, err);
    else if (cmd == 2) ok = cm::SetStartupEnabled(e, false, err);
    else if (cmd == 3)
        ok = cm::DeleteStartupEntry(e, cm::ExpandEnv(L"%ProgramData%\\FKCleaner\\Backups\\startup"), nullptr, err);
    else if (cmd == 4) {
        ok = cm::OpenStartupLocation(e, err);
        if (!err.empty()) MessageBoxW(hwnd, err.c_str(), L"启动项", ok ? MB_ICONINFORMATION : MB_ICONERROR);
        return;
    }
    if (ok) StartStartupScan(hwnd);
    else MessageBoxW(hwnd, err.c_str(), L"启动项", MB_ICONERROR);
}

void SwitchPage(HWND hwnd, Page p) {
    g_page = p;
    switch (p) {
    case Page::Clean:
        ConfigureButtons(L"分析", L"清理", nullptr, nullptr);
        PopulateClean();
        break;
    case Page::Registry:
        ConfigureButtons(L"重新扫描", L"修复所选", nullptr, nullptr);
        PopulateRegistry();
        StartRegistryScan(hwnd);
        break;
    case Page::Startup:
        ConfigureButtons(L"刷新", L"启用", L"禁用", L"删除");
        PopulateStartup();
        StartStartupScan(hwnd);
        break;
    case Page::Backup:
        ConfigureButtons(L"立即备份", L"打开目录", L"还原所选", nullptr);
        PopulateBackups();
        break;
    }
}

void OnButton(HWND hwnd, int which) {
    switch (g_page) {
    case Page::Clean:
        if (which == 0) StartAnalyze(hwnd);
        else if (which == 1) DoClean(hwnd);
        break;
    case Page::Registry:
        if (which == 0) StartRegistryScan(hwnd);
        else if (which == 1) DoFixSelected(hwnd);
        break;
    case Page::Startup:
        if (which == 0) StartStartupScan(hwnd);
        else StartupSelectedAction(hwnd, which);
        break;
    case Page::Backup:
        if (which == 0) DoBackupRegistry(hwnd);
        else if (which == 1) OpenBackupDir(hwnd);
        else if (which == 2) DoRestoreSelected(hwnd);
        break;
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS };
        InitCommonControlsEx(&icc);
        g_font = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");

        g_nav = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                WS_CHILD | WS_VISIBLE | LBS_NOTIFY | WS_VSCROLL, 10, 10, 170, 400,
                                hwnd, reinterpret_cast<HMENU>(ID_NAV), nullptr, nullptr);
        SendMessageW(g_nav, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
        const wchar_t* items[] = { L"清理", L"注册表", L"启动项", L"注册表备份" };
        for (const wchar_t* s : items) SendMessageW(g_nav, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
        SendMessageW(g_nav, LB_SETCURSEL, 0, 0);

        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                 WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS, 190, 10, 680, 400,
                                 hwnd, reinterpret_cast<HMENU>(ID_LIST), nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        SendMessageW(g_list, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);

        for (int i = 0; i < 4; ++i) {
            g_btns[i] = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                      190, 420, 110, 32, hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_BTN1 + i)),
                                      nullptr, nullptr);
            SendMessageW(g_btns[i], WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
        }

        g_progress = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
                                     WS_CHILD | PBS_MARQUEE, 190, 460, 200, 10,
                                     hwnd, reinterpret_cast<HMENU>(ID_PROGRESS), nullptr, nullptr);
        ShowWindow(g_progress, SW_HIDE);

        g_status = CreateWindowW(L"STATIC", L"就绪", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                 190, 475, 680, 22, hwnd, reinterpret_cast<HMENU>(ID_STATUS), nullptr, nullptr);
        SendMessageW(g_status, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);

        SwitchPage(hwnd, Page::Clean);
        return 0;
    }
    case WM_SIZE: {
        RECT rc;
        GetClientRect(hwnd, &rc);
        int statusY = rc.bottom - 34;
        int btnY = statusY - 44;
        int progY = btnY - 16;
        if (g_nav) MoveWindow(g_nav, 10, 10, 170, statusY - 20, TRUE);
        if (g_list) MoveWindow(g_list, 190, 10, rc.right - 200, progY - 18, TRUE);
        if (g_progress) MoveWindow(g_progress, 190, progY, rc.right - 200, 10, TRUE);
        if (g_status) MoveWindow(g_status, 190, statusY, rc.right - 200, 22, TRUE);
        int x = 190;
        for (int i = 0; i < 4; ++i) {
            if (g_btns[i]) MoveWindow(g_btns[i], x, btnY, 110, 32, TRUE);
            x += 116;
        }
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == ID_NAV && HIWORD(wp) == LBN_SELCHANGE) {
            int sel = static_cast<int>(SendMessageW(g_nav, LB_GETCURSEL, 0, 0));
            if (sel >= 0 && sel <= 3) SwitchPage(hwnd, static_cast<Page>(sel));
            return 0;
        }
        for (int i = 0; i < 4; ++i) {
            if (id == ID_BTN1 + i) {
                if (IsWindowEnabled(g_btns[i])) OnButton(hwnd, i);
                return 0;
            }
        }
        break;
    }
    case WM_SCAN_DONE: {
        auto* res = reinterpret_cast<cm::ScanResult*>(lp);
        g_scanRunning = false;
        Busy(false);
        if (res) {
            g_lastScan = std::move(*res);
            delete res;
            if (g_page == Page::Clean) PopulateClean();
        }
        return 0;
    }
    case WM_REG_DONE: {
        auto* res = reinterpret_cast<cm::RegScanResult*>(lp);
        g_regRunning = false;
        Busy(false);
        if (res) {
            g_regIssues = std::move(res->issues);
            delete res;
            if (g_page == Page::Registry) PopulateRegistry();
        }
        return 0;
    }
    case WM_STARTUP_DONE: {
        auto* res = reinterpret_cast<cm::StartupScanResult*>(lp);
        g_startupRunning = false;
        Busy(false);
        if (res) {
            g_startup = std::move(res->entries);
            delete res;
            if (g_page == Page::Startup) PopulateStartup();
        }
        return 0;
    }
    case WM_BACKUP_DONE: {
        auto* r = reinterpret_cast<cm::RegistryBackupResult*>(lp);
        g_backupRunning = false;
        Busy(false);
        if (!r) return 0;
        if (r->entries.empty()) {
            std::wstring text = r->needAdmin ? L"备份失败：需要管理员权限" : L"备份失败";
            for (const auto& e : r->errors) text += L"\n" + e;
            SetStatus(L"注册表备份失败");
            MessageBoxW(hwnd, text.c_str(), L"注册表备份", MB_ICONERROR);
        } else {
            wchar_t buf[1024];
            swprintf_s(buf, L"注册表备份完成：%zu 个 hive\n%s", r->entries.size(), r->dir.c_str());
            SetStatus(buf);
            MessageBoxW(hwnd, buf, L"注册表备份", MB_ICONINFORMATION);
            ShellExecuteW(nullptr, L"open", r->dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            if (g_page == Page::Backup) PopulateBackups();
        }
        delete r;
        return 0;
    }
    case WM_FIX_DONE: {
        auto* rep = reinterpret_cast<cm::FixReport*>(lp);
        g_fixRunning = false;
        Busy(false);
        if (rep) {
            wchar_t buf[256];
            swprintf_s(buf, L"修复完成：成功 %d，失败 %d%s", rep->fixed, rep->failed,
                       rep->aborted ? L"（备份失败已中止）" : L"");
            SetStatus(buf);
            MessageBoxW(hwnd, buf, L"注册表修复", MB_ICONINFORMATION);
            delete rep;
        }
        StartRegistryScan(hwnd);
        return 0;
    }
    case WM_NOTIFY: {
        NMHDR* nh = reinterpret_cast<NMHDR*>(lp);
        if (nh && nh->idFrom == ID_LIST && nh->code == NM_DBLCLK) {
            int idx = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
            if (idx < 0) return 0;
            if (g_page == Page::Startup && idx < static_cast<int>(g_startup.size())) {
                std::wstring err;
                bool ok = cm::OpenStartupLocation(g_startup[idx], err);
                if (!err.empty()) MessageBoxW(hwnd, err.c_str(), L"启动项", ok ? MB_ICONINFORMATION : MB_ICONERROR);
            } else if (g_page == Page::Registry && idx < static_cast<int>(g_regIssues.size())) {
                std::wstring err;
                if (!cm::OpenRegistryKey(g_regIssues[idx].hive, g_regIssues[idx].keyPath, err) && !err.empty())
                    MessageBoxW(hwnd, err.c_str(), L"注册表", MB_ICONERROR);
            } else if (g_page == Page::Backup) {
                wchar_t path[1024]{};
                ListView_GetItemText(g_list, idx, 1, path, 1024);
                if (path[0]) ShellExecuteW(nullptr, L"open", path, nullptr, nullptr, SW_SHOWNORMAL);
            }
            return 0;
        }
        break;
    }
    case WM_CONTEXTMENU: {
        if (g_page == Page::Startup && reinterpret_cast<HWND>(wp) == g_list) {
            POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
            if (pt.x == -1 && pt.y == -1) {
                RECT r;
                GetWindowRect(g_list, &r);
                pt.x = r.left + 40;
                pt.y = r.top + 40;
            }
            if (ListView_GetNextItem(g_list, -1, LVNI_SELECTED) >= 0) {
                HMENU m = CreatePopupMenu();
                AppendMenuW(m, MF_STRING, 1, L"启用");
                AppendMenuW(m, MF_STRING, 2, L"禁用");
                AppendMenuW(m, MF_STRING, 3, L"删除");
                AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(m, MF_STRING, 4, L"打开文件位置");
                int c = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
                DestroyMenu(m);
                if (c) StartupSelectedAction(hwnd, c);
            }
            return 0;
        }
        break;
    }
    case WM_CLEAN_DONE: {
        auto* out = reinterpret_cast<CleanOutcome*>(lp);
        g_cleanRunning = false;
        Busy(false);
        if (!out) return 0;
        wchar_t buf[512];
        if (out->aborted) {
            swprintf_s(buf, L"清理中止：删除 %d，失败 %d", out->deleted, out->failed);
        } else {
            swprintf_s(buf, L"清理完成：删除 %d，失败 %d，释放 %s\n隔离区：%s",
                       out->deleted, out->failed, cm::FormatSize(out->bytes).c_str(),
                       out->quarantineId.c_str());
        }
        SetStatus(buf);
        MessageBoxW(hwnd, buf, L"清理", MB_ICONINFORMATION);
        delete out;
        StartAnalyze(hwnd);
        return 0;
    }
    case WM_RESTORE_DONE: {
        auto* r = reinterpret_cast<cm::RegistryRestoreResult*>(lp);
        g_restoreRunning = false;
        Busy(false);
        if (!r) return 0;
        std::wstring text;
        wchar_t head[160];
        swprintf_s(head, L"还原完成：成功 %d，失败 %d", r->restored, r->failed);
        text = head;
        for (size_t i = 0; i < r->errors.size() && i < 5; ++i) text += L"\n" + r->errors[i];
        SetStatus(head);
        MessageBoxW(hwnd, text.c_str(), L"注册表还原",
                    r->failed == 0 ? MB_ICONINFORMATION : MB_ICONWARNING);
        delete r;
        return 0;
    }
    case WM_DESTROY:
        if (g_font) DeleteObject(g_font);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int RunGui(HINSTANCE hInst, int nCmdShow, const std::wstring& rulesDir) {
    g_rulesDir = rulesDir;
    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APPICON));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"FKCleanerWnd";
    if (!RegisterClassExW(&wc)) return 1;
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"FKCleaner 6.13",
                             WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1100, 720,
                             nullptr, nullptr, hInst, nullptr);
    if (!h) return 1;
    ShowWindow(h, nCmdShow);
    UpdateWindow(h);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
