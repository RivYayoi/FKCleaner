#include "startup/startup_scan.h"
#include "registry/registry_fix.h"
#include "cleaner/quarantine.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <taskschd.h>
#include <algorithm>
#include <cwctype>
#include <fstream>
#include <set>

namespace cm {

namespace {

std::vector<std::wstring> EnumSubKeys(HKEY h) {
    std::vector<std::wstring> out;
    wchar_t name[1024];
    for (DWORD i = 0;; ++i) {
        DWORD len = 1024;
        if (RegEnumKeyExW(h, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        out.push_back(std::wstring(name, len));
    }
    return out;
}

std::wstring QueryString(HKEY h, const std::wstring& name, DWORD* typeOut = nullptr) {
    wchar_t buf[4096];
    DWORD size = sizeof(buf);
    DWORD type = 0;
    if (RegQueryValueExW(h, name.c_str(), nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        if (typeOut) *typeOut = type;
        return buf;
    }
    return std::wstring();
}

std::wstring ApprovedSubKey(const std::wstring& source) {
    if (source == L"RunOnce") return L"RunOnce";
    if (source == L"Run32") return L"Run32";
    if (source == L"StartupFolder") return L"StartupFolder";
    return L"Run";
}

bool ReadStartupApprovedDisabled(HKEY root, const std::wstring& approvedSub,
                                 const std::wstring& valueName) {
    HKEY h{};
    std::wstring key = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\") + approvedSub;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    BYTE buf[32]{};
    DWORD size = sizeof(buf), type = 0;
    bool disabled = false;
    if (RegQueryValueExW(h, valueName.c_str(), nullptr, &type, buf, &size) == ERROR_SUCCESS &&
        type == REG_BINARY && size >= 1)
        disabled = (buf[0] & 1) != 0;
    RegCloseKey(h);
    return disabled;
}

bool WriteStartupApproved(HKEY root, const std::wstring& approvedSub, const std::wstring& valueName,
                          bool enabled, std::wstring& err) {
    HKEY h{};
    std::wstring key = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\") + approvedSub;
    if (RegCreateKeyExW(root, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &h, nullptr) != ERROR_SUCCESS) {
        err = L"无法打开 StartupApproved";
        return false;
    }
    BYTE data[12]{};
    data[0] = enabled ? 0x02 : 0x03;
    LONG rc = RegSetValueExW(h, valueName.c_str(), 0, REG_BINARY, data, sizeof(data));
    RegCloseKey(h);
    if (rc != ERROR_SUCCESS) { err = L"写入 StartupApproved 失败"; return false; }
    return true;
}

bool IsRegistrySource(const std::wstring& s) {
    return s == L"Run" || s == L"RunOnce" || s == L"Run32";
}

std::wstring IsoNowForFile() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf_s(buf, L"%04d%02d%02d_%02d%02d%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool RunProcessEx(const std::wstring& cmd, DWORD timeoutMs, std::string* output) {
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE rd = nullptr, wr = nullptr;
    if (output && !CreatePipe(&rd, &wr, &sa, 0)) return false;
    if (wr) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    if (wr) { si.dwFlags |= STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; }
    std::wstring mut = cmd;
    BOOL ok = CreateProcessW(nullptr, &mut[0], nullptr, nullptr, wr ? TRUE : FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (wr) CloseHandle(wr);
    if (!ok) {
        if (rd) CloseHandle(rd);
        return false;
    }
    if (output && rd) {
        char buf[4096];
        DWORD read = 0;
        while (ReadFile(rd, buf, sizeof(buf), &read, nullptr) && read > 0)
            output->append(buf, read);
        CloseHandle(rd);
    }
    WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code == 0;
}

std::wstring SanitizeFileName(const std::wstring& s) {
    std::wstring out = s;
    for (auto& c : out)
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' || c == L'"' ||
            c == L'<' || c == L'>' || c == L'|')
            c = L'_';
    return out;
}

std::wstring BstrToStr(BSTR b) {
    return b ? std::wstring(b, SysStringLen(b)) : std::wstring();
}

bool ListTasksCom(ITaskFolder* folder, StartupScanResult& out,
                  const std::function<void(const StartupEntry&)>& progress);

bool EnumerateTaskFolders(ITaskFolder* parent, StartupScanResult& out,
                          const std::function<void(const StartupEntry&)>& progress) {
    if (!ListTasksCom(parent, out, progress)) return false;
    ITaskFolderCollection* folders = nullptr;
    if (FAILED(parent->GetFolders(0, &folders)) || !folders) return true;
    LONG count = 0;
    folders->get_Count(&count);
    bool ok = true;
    for (LONG i = 1; i <= count; ++i) {
        VARIANT idx;
        VariantInit(&idx);
        idx.vt = VT_I4;
        idx.lVal = i;
        ITaskFolder* sub = nullptr;
        if (SUCCEEDED(folders->get_Item(idx, &sub)) && sub) {
            ok = EnumerateTaskFolders(sub, out, progress) && ok;
            sub->Release();
        }
    }
    folders->Release();
    return ok;
}

bool ListTasksCom(ITaskFolder* folder, StartupScanResult& out,
                  const std::function<void(const StartupEntry&)>& progress) {
    IRegisteredTaskCollection* tasks = nullptr;
    if (FAILED(folder->GetTasks(1 /*TASK_ENUM_HIDDEN*/, &tasks)) || !tasks) return false;
    LONG count = 0;
    tasks->get_Count(&count);
    for (LONG i = 1; i <= count; ++i) {
        VARIANT idx;
        VariantInit(&idx);
        idx.vt = VT_I4;
        idx.lVal = i;
        IRegisteredTask* task = nullptr;
        if (FAILED(tasks->get_Item(idx, &task)) || !task) continue;

        BSTR bname = nullptr, bpath = nullptr;
        task->get_Name(&bname);
        task->get_Path(&bpath);
        VARIANT_BOOL enabled = VARIANT_FALSE;
        task->get_Enabled(&enabled);
        TASK_STATE state = TASK_STATE_UNKNOWN;
        task->get_State(&state);

        StartupEntry e;
        e.name = BstrToStr(bname);
        e.taskPath = BstrToStr(bpath);
        e.source = L"ScheduledTask";
        e.location = e.taskPath;
        e.hive = L"System";
        e.userScope = false;
        e.enabled = enabled != VARIANT_FALSE && state != TASK_STATE_DISABLED;

        ITaskDefinition* def = nullptr;
        if (SUCCEEDED(task->get_Definition(&def)) && def) {
            IActionCollection* acts = nullptr;
            if (SUCCEEDED(def->get_Actions(&acts)) && acts) {
                LONG ac = 0;
                acts->get_Count(&ac);
                for (LONG a = 1; a <= ac; ++a) {
                    IAction* act = nullptr;
                    if (FAILED(acts->get_Item(a, &act)) || !act) continue;
                    IExecAction* ex = nullptr;
                    if (SUCCEEDED(act->QueryInterface(__uuidof(IExecAction), reinterpret_cast<void**>(&ex))) && ex) {
                        BSTR bp = nullptr, ba = nullptr;
                        ex->get_Path(&bp);
                        ex->get_Arguments(&ba);
                        std::wstring path = BstrToStr(bp);
                        std::wstring args = BstrToStr(ba);
                        SysFreeString(bp);
                        SysFreeString(ba);
                        if (!path.empty()) {
                            e.command = args.empty() ? path : (L"\"" + path + L"\" " + args);
                            ex->Release();
                            act->Release();
                            break;
                        }
                        ex->Release();
                    }
                    act->Release();
                }
                acts->Release();
            }
            def->Release();
        }

        e.targetPath = ParseStartupTarget(e.command);
        e.targetExists = !e.targetPath.empty() && FileExists(e.targetPath);
        out.entries.push_back(e);
        if (progress) progress(e);
        SysFreeString(bname);
        SysFreeString(bpath);
        task->Release();
    }
    tasks->Release();
    return true;
}

bool ScanScheduledTasksCom(StartupScanResult& out,
                           const std::function<void(const StartupEntry&)>& progress) {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool uninit = (hr == S_OK || hr == S_FALSE);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return false;

    ITaskService* svc = nullptr;
    bool ok = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_ITaskService, reinterpret_cast<void**>(&svc))) && svc) {
        VARIANT empty;
        VariantInit(&empty);
        if (SUCCEEDED(svc->Connect(empty, empty, empty, empty))) {
            ITaskFolder* root = nullptr;
            BSTR rootPath = SysAllocString(L"\\");
            if (SUCCEEDED(svc->GetFolder(rootPath, &root)) && root) {
                ok = EnumerateTaskFolders(root, out, progress);
                root->Release();
            }
            SysFreeString(rootPath);
        }
        svc->Release();
    }
    if (uninit) CoUninitialize();
    return ok;
}

void ScanScheduledTasksFallback(StartupScanResult& out,
                                const std::function<void(const StartupEntry&)>& progress) {
    wchar_t win[MAX_PATH]{};
    GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring root = std::wstring(win) + L"\\System32\\Tasks";
    std::vector<std::wstring> stack{ root };
    while (!stack.empty()) {
        std::wstring dir = stack.back();
        stack.pop_back();
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring full = JoinPath(dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                stack.push_back(full);
                continue;
            }
            std::wstring rel = full.substr(root.size());
            StartupEntry e;
            e.name = rel;
            e.source = L"ScheduledTask";
            e.location = full;
            e.taskPath = rel;
            e.hive = L"System";
            e.userScope = false;
            out.entries.push_back(e);
            if (progress) progress(e);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

void ScanRunKeys(StartupScanResult& out, const std::function<void(const StartupEntry&)>& progress) {
    struct Loc { HKEY root; const wchar_t* path; bool user; const wchar_t* source; };
    const Loc locs[] = {
        { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", true,  L"Run" },
        { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", true, L"RunOnce" },
        { HKEY_CURRENT_USER,  L"Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", true, L"Run32" },
        { HKEY_CURRENT_USER,  L"Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", true, L"RunOnce" },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", false, L"Run" },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", false, L"RunOnce" },
        { HKEY_LOCAL_MACHINE, L"Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", false, L"Run32" },
        { HKEY_LOCAL_MACHINE, L"Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", false, L"RunOnce" },
    };
    for (const auto& loc : locs) {
        HKEY h{};
        if (RegOpenKeyExW(loc.root, loc.path, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) continue;
        wchar_t name[1024];
        for (DWORD i = 0;; ++i) {
            DWORD len = 1024;
            if (RegEnumValueW(h, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring vn(name, len);
            StartupEntry e;
            e.name = vn;
            e.command = QueryString(h, vn);
            e.source = loc.source;
            e.location = loc.path;
            e.valueName = vn;
            e.hive = loc.user ? L"HKCU" : L"HKLM";
            e.userScope = loc.user;
            e.enabled = !ReadStartupApprovedDisabled(loc.root, ApprovedSubKey(loc.source), vn);
            e.targetPath = ParseStartupTarget(e.command);
            e.targetExists = !e.targetPath.empty() && FileExists(e.targetPath);
            out.entries.push_back(e);
            if (progress) progress(e);
        }
        RegCloseKey(h);
    }
}

void ScanStartupFolders(StartupScanResult& out, const std::function<void(const StartupEntry&)>& progress) {
    struct Loc { int csidl; bool user; };
    const Loc locs[] = { { CSIDL_STARTUP, true }, { CSIDL_COMMON_STARTUP, false } };
    for (const auto& loc : locs) {
        wchar_t dir[MAX_PATH]{};
        if (FAILED(SHGetFolderPathW(nullptr, loc.csidl, nullptr, 0, dir))) continue;
        std::wstring pattern = std::wstring(dir) + L"\\*";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (EndsWithI(fd.cFileName, L"desktop.ini")) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            StartupEntry e;
            e.name = fd.cFileName;
            e.command = JoinPath(dir, fd.cFileName);
            e.source = L"StartupFolder";
            e.location = e.command;
            e.valueName = e.command;
            e.hive = loc.user ? L"HKCU" : L"HKLM";
            e.userScope = loc.user;
            e.enabled = !EndsWithI(fd.cFileName, L".disabled") &&
                        !ReadStartupApprovedDisabled(loc.user ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE,
                                                     L"StartupFolder", e.command);
            e.targetPath = e.command;
            e.targetExists = true;
            out.entries.push_back(e);
            if (progress) progress(e);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

std::wstring TryClsidModule(HKEY root, const std::wstring& prefix, const std::wstring& clsid, REGSAM view) {
    for (const wchar_t* srv : { L"InprocServer32", L"LocalServer32" }) {
        std::wstring sub = prefix + L"CLSID\\" + clsid + L"\\" + srv;
        HKEY h{};
        if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | view, &h) != ERROR_SUCCESS) continue;
        std::wstring v = QueryString(h, L"");
        RegCloseKey(h);
        if (v.empty()) continue;
        std::wstring path = ParseStartupTarget(v);
        if (!path.empty() && FileExists(path)) return path;
    }
    return std::wstring();
}

std::wstring ResolveClsidModule(const std::wstring& clsid) {
    if (clsid.size() < 3 || clsid[0] != L'{') return std::wstring();
    for (REGSAM view : { static_cast<REGSAM>(KEY_WOW64_64KEY), static_cast<REGSAM>(KEY_WOW64_32KEY) }) {
        std::wstring p = TryClsidModule(HKEY_CLASSES_ROOT, L"", clsid, view);
        if (!p.empty()) return p;
    }
    for (REGSAM view : { static_cast<REGSAM>(KEY_WOW64_64KEY), static_cast<REGSAM>(KEY_WOW64_32KEY) }) {
        std::wstring p = TryClsidModule(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\", clsid, view);
        if (!p.empty()) return p;
    }
    return TryClsidModule(HKEY_CURRENT_USER, L"Software\\Classes\\", clsid, 0);
}

void ScanContextMenu(StartupScanResult& out, const std::function<void(const StartupEntry&)>& progress) {
    const wchar_t* roots[] = {
        L"*\\shellex\\ContextMenuHandlers",
        L"AllFilesystemObjects\\shellex\\ContextMenuHandlers",
        L"Directory\\shellex\\ContextMenuHandlers",
        L"Folder\\shellex\\ContextMenuHandlers",
        L"Directory\\Background\\shellex\\ContextMenuHandlers",
        L"Drive\\shellex\\ContextMenuHandlers",
    };
    std::set<std::wstring> seen;
    for (const wchar_t* rp : roots) {
        for (REGSAM view : { static_cast<REGSAM>(KEY_WOW64_64KEY), static_cast<REGSAM>(KEY_WOW64_32KEY) }) {
            HKEY h{};
            if (RegOpenKeyExW(HKEY_CLASSES_ROOT, rp, 0, KEY_READ | view, &h) != ERROR_SUCCESS) continue;
            for (const auto& sub : EnumSubKeys(h)) {
                HKEY hs{};
                if (RegOpenKeyExW(h, sub.c_str(), 0, KEY_READ | view, &hs) != ERROR_SUCCESS) continue;
                std::wstring clsid = QueryString(hs, L"");
                RegCloseKey(hs);
                // 同一处理程序在多个根下重复注册，按 名称+CLSID 去重
                if (!seen.insert(sub + L"|" + clsid).second) continue;
                StartupEntry e;
                e.name = sub;
                e.source = L"ContextMenu";
                e.location = std::wstring(rp) + L"\\" + sub;
                e.command = clsid;
                e.hive = L"HKCR";
                e.userScope = false;
                if (!clsid.empty()) {
                    std::wstring mod = ResolveClsidModule(clsid);
                    if (!mod.empty()) e.command = mod;
                }
                e.targetPath = ParseStartupTarget(e.command);
                e.targetExists = !e.targetPath.empty() && FileExists(e.targetPath);
                out.entries.push_back(e);
                if (progress) progress(e);
            }
            RegCloseKey(h);
        }
    }
}

} // namespace

std::wstring ParseStartupTarget(const std::wstring& command) {
    std::wstring s = Trim(command);
    if (s.empty()) return std::wstring();
    if (s[0] == L'"') {
        size_t e = s.find(L'"', 1);
        if (e != std::wstring::npos) return ExpandEnv(s.substr(1, e - 1));
    }
    std::wstring lower = s;
    std::transform(lower.begin(), lower.end(), lower.begin(), towlower);
    static const wchar_t* exts[] = { L".exe", L".com", L".bat", L".cmd", L".lnk", L".dll" };
    size_t cut = std::wstring::npos;
    for (const wchar_t* ext : exts) {
        size_t p = lower.find(ext);
        if (p != std::wstring::npos) {
            size_t end = p + wcslen(ext);
            if (cut == std::wstring::npos || end < cut) cut = end;
        }
    }
    if (cut != std::wstring::npos) return ExpandEnv(s.substr(0, cut));
    size_t space = s.find(L' ');
    return ExpandEnv(space == std::wstring::npos ? s : s.substr(0, space));
}

StartupScanResult ScanStartup(const std::function<void(const StartupEntry&)>& progress) {
    StartupScanResult res;
    ScanRunKeys(res, progress);
    ScanStartupFolders(res, progress);
    if (!ScanScheduledTasksCom(res, progress))
        ScanScheduledTasksFallback(res, progress);
    ScanContextMenu(res, progress);

    // 去重：来源 + 位置 + 值名
    std::vector<StartupEntry> unique;
    std::set<std::wstring> seen;
    for (auto& e : res.entries) {
        std::wstring key = e.source + L"|" + e.location + L"|" + e.valueName;
        if (seen.insert(key).second) unique.push_back(e);
    }
    res.entries.swap(unique);
    return res;
}

bool DeleteStartupEntry(const StartupEntry& e, const std::wstring& backupDir,
                        Quarantine* quarantine, std::wstring& err) {
    if (IsRegistrySource(e.source)) {
        RegIssue i;
        i.hive = e.userScope ? L"HKCU" : L"HKLM";
        i.keyPath = e.location;
        i.valueName = e.valueName;
        i.fix = RegFixKind::DeleteValue;
        i.is64 = true;
        FixReport r = FixRegistryIssues({ i }, backupDir, quarantine);
        if (r.aborted || r.failed) { err = L"删除 Run 项失败"; return false; }
        HKEY root = e.userScope ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
        std::wstring key = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\") +
                           ApprovedSubKey(e.source);
        HKEY h{};
        if (RegOpenKeyExW(root, key.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS) {
            RegDeleteValueW(h, e.valueName.c_str());
            RegCloseKey(h);
        }
        return true;
    }
    if (e.source == L"StartupFolder") {
        if (quarantine) {
            if (!quarantine->StoreFile(e.location, err)) return false;
        } else if (!DeleteFileW(e.location.c_str())) {
            err = L"删除启动文件夹项失败";
            return false;
        }
        HKEY root = e.userScope ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
        HKEY h{};
        if (RegOpenKeyExW(root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder",
                          0, KEY_SET_VALUE | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS) {
            RegDeleteValueW(h, e.location.c_str());
            RegCloseKey(h);
        }
        return true;
    }
    if (e.source == L"ScheduledTask") {
        std::wstring tn = e.taskPath.empty() ? e.location : e.taskPath;
        if (!tn.empty() && tn[0] == L'\\') tn.erase(0, 1);
        if (!backupDir.empty()) {
            CreateDirectoryW(backupDir.c_str(), nullptr);
            std::string xml;
            std::wstring q = L"schtasks.exe /Query /TN \"" + tn + L"\" /XML";
            if (RunProcessEx(q, 30000, &xml) && !xml.empty()) {
                std::wstring file = JoinPath(backupDir, SanitizeFileName(tn) + L"_" + IsoNowForFile() + L".xml");
                std::ofstream f(file.c_str(), std::ios::binary);
                if (f) f.write(xml.data(), static_cast<std::streamsize>(xml.size()));
            }
        }
        std::wstring cmd = L"schtasks.exe /Delete /TN \"" + tn + L"\" /F";
        if (!RunProcessEx(cmd, 30000, nullptr)) { err = L"删除计划任务失败"; return false; }
        return true;
    }
    if (e.source == L"ContextMenu") {
        RegIssue i;
        i.hive = L"HKCR";
        i.keyPath = e.location;
        i.fix = RegFixKind::DeleteKeyTree;
        i.is64 = true;
        FixReport r = FixRegistryIssues({ i }, backupDir, quarantine);
        if (r.aborted || r.failed) { err = L"删除右键菜单项失败"; return false; }
        return true;
    }
    err = L"未知启动项来源";
    return false;
}

bool SetStartupEnabled(const StartupEntry& e, bool enabled, std::wstring& err) {
    if (IsRegistrySource(e.source) || e.source == L"StartupFolder") {
        HKEY root = e.userScope ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
        std::wstring valueName = e.source == L"StartupFolder" ? e.location : e.valueName;
        return WriteStartupApproved(root, ApprovedSubKey(e.source), valueName, enabled, err);
    }
    if (e.source == L"ScheduledTask") {
        std::wstring tn = e.taskPath.empty() ? e.location : e.taskPath;
        if (!tn.empty() && tn[0] == L'\\') tn.erase(0, 1);
        std::wstring cmd = L"schtasks.exe /Change /TN \"" + tn + L"\" " +
                           (enabled ? L"/ENABLE" : L"/DISABLE");
        if (!RunProcessEx(cmd, 30000, nullptr)) {
            err = enabled ? L"启用计划任务失败" : L"禁用计划任务失败";
            return false;
        }
        return true;
    }
    err = L"该来源不支持启用/禁用";
    return false;
}

namespace {

void CopyTaskPathToClipboard(const std::wstring& text) {
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* p = GlobalLock(mem);
        if (p) {
            memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

} // namespace

bool OpenStartupLocation(const StartupEntry& e, std::wstring& err) {
    auto reveal = [&](const std::wstring& path) {
        std::wstring args = L"/select,\"" + path + L"\"";
        HINSTANCE r = ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) > 32) { err.clear(); return true; }
        err = L"无法打开资源管理器";
        return false;
    };

    if (!e.targetPath.empty() && FileExists(e.targetPath)) return reveal(e.targetPath);
    if ((e.source == L"StartupFolder" || e.source == L"ScheduledTask") &&
        !e.location.empty() && FileExists(e.location))
        return reveal(e.location);

    if (e.source == L"ContextMenu") {
        std::wstring mod = e.command;
        if (mod.size() >= 3 && mod[0] == L'{') mod = ResolveClsidModule(mod);
        if (!mod.empty() && FileExists(mod)) return reveal(mod);
        if (!e.hive.empty() && !e.location.empty()) {
            std::wstring e2;
            if (OpenRegistryKey(e.hive, e.location, e2)) {
                err = L"该 CLSID 未注册模块（可能是卸载残留），已定位到注册表处理程序键";
                return true;
            }
            err = e2;
            return false;
        }
    }

    if (e.source == L"ScheduledTask") {
        CopyTaskPathToClipboard(e.location);
        HINSTANCE r = ShellExecuteW(nullptr, L"open", L"taskschd.msc", nullptr, nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) > 32) {
            err = L"目标文件缺失：已打开任务计划程序，任务路径已复制到剪贴板";
            return true;
        }
        err = L"目标文件缺失，且无法打开任务计划程序";
        return false;
    }

    if (!e.hive.empty() && !e.location.empty()) {
        std::wstring e2;
        if (OpenRegistryKey(e.hive, e.location, e2)) { err.clear(); return true; }
        err = e2;
        return false;
    }

    if (!e.location.empty() && FileExists(e.location)) return reveal(e.location);
    err = L"该项没有可定位的目标";
    return false;
}

} // namespace cm
