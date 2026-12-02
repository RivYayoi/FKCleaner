#include "registry/registry_scan.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <algorithm>
#include <vector>

namespace cm {

namespace {

struct HiveRoot {
    const wchar_t* name;
    HKEY key;
};

HiveRoot ResolveHive(const std::wstring& hive) {
    if (EqualsI(hive, L"HKLM") || EqualsI(hive, L"HKEY_LOCAL_MACHINE")) return { L"HKLM", HKEY_LOCAL_MACHINE };
    if (EqualsI(hive, L"HKCU") || EqualsI(hive, L"HKEY_CURRENT_USER")) return { L"HKCU", HKEY_CURRENT_USER };
    if (EqualsI(hive, L"HKCR") || EqualsI(hive, L"HKEY_CLASSES_ROOT")) return { L"HKCR", HKEY_CLASSES_ROOT };
    if (EqualsI(hive, L"HKU") || EqualsI(hive, L"HKEY_USERS")) return { L"HKU", HKEY_USERS };
    return { L"", nullptr };
}

std::vector<std::wstring> EnumSubKeys(HKEY h) {
    std::vector<std::wstring> out;
    wchar_t name[1024];
    for (DWORD i = 0;; ++i) {
        DWORD len = 1024;
        LONG rc = RegEnumKeyExW(h, i, name, &len, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) break;
        out.push_back(std::wstring(name, len));
    }
    return out;
}

struct ValueInfo {
    std::wstring name;
    DWORD type = 0;
    std::wstring str;
};

std::vector<ValueInfo> EnumValues(HKEY h) {
    std::vector<ValueInfo> out;
    wchar_t name[1024];
    for (DWORD i = 0;; ++i) {
        DWORD len = 1024, type = 0, size = 0;
        LONG rc = RegEnumValueW(h, i, name, &len, nullptr, &type, nullptr, &size);
        if (rc != ERROR_SUCCESS) break;
        ValueInfo v;
        v.name.assign(name, len);
        v.type = type;
        if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
            std::vector<wchar_t> buf(size / sizeof(wchar_t) + 2, 0);
            DWORD sz = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
            if (RegQueryValueExW(h, v.name.c_str(), nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &sz) == 0) {
                v.str.assign(buf.data());
            }
        }
        out.push_back(v);
    }
    return out;
}

bool OpenKey(HKEY base, const std::wstring& path, REGSAM extra, HKEY& out) {
    return RegOpenKeyExW(base, path.c_str(), 0, KEY_READ | extra, &out) == ERROR_SUCCESS;
}

bool RegValueExists(HKEY h, const std::wstring& name) {
    return RegQueryValueExW(h, name.c_str(), nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

std::wstring QueryString(HKEY h, const std::wstring& name) {
    wchar_t buf[4096];
    DWORD size = sizeof(buf);
    DWORD type = 0;
    if (RegQueryValueExW(h, name.c_str(), nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ))
        return buf;
    return std::wstring();
}

void AddIssue(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& progress,
              const std::wstring& hive, const std::wstring& key, const std::wstring& value,
              const std::wstring& desc, RegFixKind fix, bool is64) {
    RegIssue i;
    i.ruleId = r.id;
    i.ruleName = r.name;
    i.group = r.group;
    i.categoryId = r.categoryId;
    i.hive = hive;
    i.keyPath = key;
    i.valueName = value;
    i.description = desc;
    i.fix = fix;
    i.is64 = is64;
    out.issues.push_back(i);
    if (progress) progress(i);
}

bool FileFromRegistryValueExists(const std::wstring& raw) {
    std::wstring p = ExpandRegStrings(raw);
    if (p.empty()) return false;
    p = ExtractExecutablePath(p);
    if (p.empty()) return true; // 非路径型值不判为失效
    if (p.find(L'\\') == std::wstring::npos) return true;
    return FileExists(p) || DirExists(p);
}

// ---- 各 validator ----

void V_SharedDlls(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs";
    for (bool is64 : { true, false }) {
        HKEY h{};
        if (!OpenKey(HKEY_LOCAL_MACHINE, key, is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY, h)) continue;
        for (const auto& v : EnumValues(h)) {
            ++out.scannedKeys;
            std::wstring path = ExpandRegStrings(v.name);
            if (!path.empty() && !FileExists(path))
                AddIssue(r, out, p, L"HKLM", key, v.name, L"SharedDLLs 指向的文件不存在", RegFixKind::DeleteValue, is64);
        }
        RegCloseKey(h);
    }
}

void V_FileExts(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    HKEY hkcr{};
    if (RegOpenKeyExW(HKEY_CLASSES_ROOT, L"", 0, KEY_READ | KEY_WOW64_64KEY, &hkcr) != ERROR_SUCCESS) return;
    std::vector<std::wstring> subs = EnumSubKeys(hkcr);
    RegCloseKey(hkcr);
    for (const auto& sub : subs) {
        if (sub.empty() || sub[0] != L'.') continue;
        ++out.scannedKeys;
        HKEY h{};
        if (!OpenKey(HKEY_CLASSES_ROOT, sub, KEY_WOW64_64KEY, h)) continue;
        std::wstring progId = QueryString(h, L"");
        RegCloseKey(h);
        if (progId.empty()) {
            AddIssue(r, out, p, L"HKCR", sub, L"", L"扩展名未关联任何 ProgID", RegFixKind::DeleteKeyTree, true);
            continue;
        }
        HKEY hp{};
        if (!OpenKey(HKEY_CLASSES_ROOT, progId, KEY_WOW64_64KEY, hp)) {
            AddIssue(r, out, p, L"HKCR", sub, L"", L"扩展名指向不存在的 ProgID: " + progId,
                     RegFixKind::DeleteKeyTree, true);
            continue;
        }
        RegCloseKey(hp);
    }
}

void V_ActiveX(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    HKEY hkcr{};
    if (!OpenKey(HKEY_CLASSES_ROOT, L"CLSID", KEY_WOW64_64KEY, hkcr)) return;
    std::vector<std::wstring> guids = EnumSubKeys(hkcr);
    RegCloseKey(hkcr);
    for (const auto& g : guids) {
        if (g.empty() || g[0] != L'{') continue;
        std::wstring k = L"CLSID\\" + g + L"\\InprocServer32";
        HKEY h{};
        if (!OpenKey(HKEY_CLASSES_ROOT, k, KEY_WOW64_64KEY, h)) continue;
        ++out.scannedKeys;
        std::wstring dll = QueryString(h, L"");
        RegCloseKey(h);
        if (!dll.empty() && !FileFromRegistryValueExists(dll))
            AddIssue(r, out, p, L"HKCR", k, L"", L"InprocServer32 指向的 DLL 不存在", RegFixKind::DeleteKeyTree, true);
    }
}

void V_Interface(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    HKEY hkcr{};
    if (!OpenKey(HKEY_CLASSES_ROOT, L"Interface", KEY_WOW64_64KEY, hkcr)) return;
    std::vector<std::wstring> guids = EnumSubKeys(hkcr);
    RegCloseKey(hkcr);
    for (const auto& g : guids) {
        std::wstring k = L"Interface\\" + g + L"\\ProxyStubClsid32";
        HKEY h{};
        if (!OpenKey(HKEY_CLASSES_ROOT, k, KEY_WOW64_64KEY, h)) continue;
        ++out.scannedKeys;
        std::wstring clsid = QueryString(h, L"");
        RegCloseKey(h);
        if (clsid.empty()) continue;
        HKEY hc{};
        if (!OpenKey(HKEY_CLASSES_ROOT, L"CLSID\\" + clsid, KEY_WOW64_64KEY, hc))
            AddIssue(r, out, p, L"HKCR", k, L"", L"ProxyStubClsid32 指向不存在的 CLSID: " + clsid,
                     RegFixKind::DeleteValue, true);
        else
            RegCloseKey(hc);
    }
}

void V_AppOpenWith(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    HKEY h{};
    if (!OpenKey(HKEY_CLASSES_ROOT, L"Applications", KEY_WOW64_64KEY, h)) return;
    std::vector<std::wstring> subs = EnumSubKeys(h);
    RegCloseKey(h);
    for (const auto& exe : subs) {
        std::wstring k = L"Applications\\" + exe + L"\\shell\\open\\command";
        HKEY hc{};
        if (!OpenKey(HKEY_CLASSES_ROOT, k, KEY_WOW64_64KEY, hc)) continue;
        ++out.scannedKeys;
        std::wstring cmd = QueryString(hc, L"");
        RegCloseKey(hc);
        if (!cmd.empty() && !FileFromRegistryValueExists(cmd))
            AddIssue(r, out, p, L"HKCR", k, L"", L"Applications 打开命令指向的程序不存在",
                     RegFixKind::DeleteKeyTree, true);
    }
}

void V_Fonts(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts";
    for (bool is64 : { true, false }) {
        HKEY h{};
        if (!OpenKey(HKEY_LOCAL_MACHINE, key, is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY, h)) continue;
        wchar_t win[MAX_PATH]{};
        GetWindowsDirectoryW(win, MAX_PATH);
        for (const auto& v : EnumValues(h)) {
            ++out.scannedKeys;
            std::wstring file = ExpandRegStrings(v.str);
            if (file.empty()) continue;
            std::wstring full = file.find(L'\\') == std::wstring::npos
                                    ? std::wstring(win) + L"\\Fonts\\" + file
                                    : file;
            if (!FileExists(full))
                AddIssue(r, out, p, L"HKLM", key, v.name, L"字体文件不存在: " + file, RegFixKind::DeleteValue, is64);
        }
        RegCloseKey(h);
    }
}

void V_AppPaths(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
    for (bool is64 : { true, false }) {
        HKEY h{};
        if (!OpenKey(HKEY_LOCAL_MACHINE, key, is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY, h)) continue;
        std::vector<std::wstring> subs = EnumSubKeys(h);
        RegCloseKey(h);
        for (const auto& exe : subs) {
            std::wstring k = key + L"\\" + exe;
            HKEY hk{};
            if (!OpenKey(HKEY_LOCAL_MACHINE, k, is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY, hk)) continue;
            ++out.scannedKeys;
            std::wstring path = QueryString(hk, L"");
            RegCloseKey(hk);
            if (!path.empty() && !FileExists(ExpandRegStrings(path)))
                AddIssue(r, out, p, L"HKLM", k, L"", L"App Paths 指向的程序不存在", RegFixKind::DeleteKeyTree, is64);
        }
    }
}

void V_Help(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\Help";
    HKEY h{};
    if (!OpenKey(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY, h)) return;
    wchar_t win[MAX_PATH]{};
    GetWindowsDirectoryW(win, MAX_PATH);
    for (const auto& v : EnumValues(h)) {
        ++out.scannedKeys;
        std::wstring file = ExpandRegStrings(v.str);
        if (file.empty()) continue;
        std::wstring full = file.find(L'\\') == std::wstring::npos ? std::wstring(win) + L"\\Help\\" + file : file;
        if (!FileExists(full))
            AddIssue(r, out, p, L"HKLM", key, v.name, L"帮助文件不存在: " + file, RegFixKind::DeleteValue, true);
    }
    RegCloseKey(h);
}

void V_Installer(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\Folders";
    HKEY h{};
    if (!OpenKey(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY, h)) return;
    for (const auto& v : EnumValues(h)) {
        ++out.scannedKeys;
        std::wstring dir = ExpandRegStrings(v.name);
        if (!dir.empty() && !DirExists(dir))
            AddIssue(r, out, p, L"HKLM", key, v.name, L"安装器记录的目录不存在", RegFixKind::DeleteValue, true);
    }
    RegCloseKey(h);
}

void V_OldSoftware(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    for (bool is64 : { true, false }) {
        HKEY h{};
        if (!OpenKey(HKEY_LOCAL_MACHINE, key, is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY, h)) continue;
        std::vector<std::wstring> subs = EnumSubKeys(h);
        RegCloseKey(h);
        for (const auto& name : subs) {
            std::wstring k = key + L"\\" + name;
            HKEY hk{};
            if (!OpenKey(HKEY_LOCAL_MACHINE, k, is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY, hk)) continue;
            ++out.scannedKeys;
            std::wstring display = QueryString(hk, L"DisplayName");
            std::wstring uninstall = QueryString(hk, L"UninstallString");
            std::wstring location = QueryString(hk, L"InstallLocation");
            RegCloseKey(hk);
            bool bad = false;
            if (display.empty() && uninstall.empty()) bad = true;
            else if (!location.empty() && !DirExists(ExpandRegStrings(location))) bad = true;
            else if (!uninstall.empty()) {
                std::wstring exe = ExtractExecutablePath(ExpandRegStrings(uninstall));
                if (!exe.empty() && exe.find(L'\\') != std::wstring::npos && !FileExists(exe)) bad = true;
            }
            if (bad)
                AddIssue(r, out, p, L"HKLM", k, L"", L"无效/过时的卸载项", RegFixKind::DeleteKeyTree, is64);
        }
    }
}

void V_RunStartup(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    struct Loc { HKEY root; const wchar_t* hive; const wchar_t* path; };
    const Loc locs[] = {
        { HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
        { HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
        { HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" },
    };
    for (const auto& loc : locs) {
        HKEY h{};
        if (RegOpenKeyExW(loc.root, loc.path, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
        for (const auto& v : EnumValues(h)) {
            ++out.scannedKeys;
            std::wstring cmd = ExpandRegStrings(v.str);
            std::wstring exe = ExtractExecutablePath(cmd);
            if (!exe.empty() && exe.find(L'\\') != std::wstring::npos && !FileExists(exe))
                AddIssue(r, out, p, loc.hive, loc.path, v.name, L"启动项指向的程序不存在", RegFixKind::DeleteValue, true);
        }
        RegCloseKey(h);
    }
}

void V_StartMenuOrder(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MenuOrder\\Start Menu";
    HKEY h{};
    if (!OpenKey(HKEY_CURRENT_USER, key, 0, h)) return;
    std::vector<std::wstring> subs = EnumSubKeys(h);
    RegCloseKey(h);
    for (const auto& s : subs) {
        ++out.scannedKeys;
        std::wstring k = key + L"\\" + s;
        HKEY hk{};
        if (!OpenKey(HKEY_CURRENT_USER, k, 0, hk)) continue;
        auto vals = EnumValues(hk);
        auto sub2 = EnumSubKeys(hk);
        RegCloseKey(hk);
        if (vals.empty() && sub2.empty())
            AddIssue(r, out, p, L"HKCU", k, L"", L"空的开始菜单排序项", RegFixKind::DeleteKey, false);
    }
}

void V_MuiCache(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key =
        L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
    HKEY h{};
    if (!OpenKey(HKEY_CURRENT_USER, key, 0, h)) return;
    for (const auto& v : EnumValues(h)) {
        ++out.scannedKeys;
        std::wstring name = v.name;
        if (EndsWithI(name, L".FriendlyAppName")) name = name.substr(0, name.size() - 16);
        else if (EndsWithI(name, L".ApplicationCompany")) name = name.substr(0, name.size() - 21);
        else continue;
        if (name.find(L'\\') != std::wstring::npos && !FileExists(name))
            AddIssue(r, out, p, L"HKCU", key, v.name, L"MUI 缓存指向的程序不存在", RegFixKind::DeleteValue, false);
    }
    RegCloseKey(h);
}

void V_SoundEvents(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"AppEvents\\Schemes\\Apps";
    HKEY h{};
    if (!OpenKey(HKEY_CURRENT_USER, key, 0, h)) return;
    std::vector<std::wstring> apps = EnumSubKeys(h);
    RegCloseKey(h);
    wchar_t win[MAX_PATH]{};
    GetWindowsDirectoryW(win, MAX_PATH);
    for (const auto& app : apps) {
        std::wstring appKey = key + L"\\" + app;
        HKEY ha{};
        if (!OpenKey(HKEY_CURRENT_USER, appKey, 0, ha)) continue;
        std::vector<std::wstring> schemes = EnumSubKeys(ha);
        RegCloseKey(ha);
        for (const auto& sc : schemes) {
            std::wstring sk = appKey + L"\\" + sc;
            HKEY hs{};
            if (!OpenKey(HKEY_CURRENT_USER, sk, 0, hs)) continue;
            std::vector<std::wstring> events = EnumSubKeys(hs);
            RegCloseKey(hs);
            for (const auto& ev : events) {
                std::wstring ek = sk + L"\\" + ev + L"\\.Current";
                HKEY he{};
                if (!OpenKey(HKEY_CURRENT_USER, ek, 0, he)) continue;
                ++out.scannedKeys;
                std::wstring wav = QueryString(he, L"");
                RegCloseKey(he);
                if (wav.empty()) continue;
                std::wstring full = wav.find(L'\\') == std::wstring::npos ? std::wstring(win) + L"\\Media\\" + wav : wav;
                if (!FileExists(ExpandRegStrings(full)))
                    AddIssue(r, out, p, L"HKCU", ek, L"", L"声音事件指向的音频文件不存在",
                             RegFixKind::DeleteValue, false);
            }
        }
    }
}

void V_WindowsServices(const RegRule& r, RegScanResult& out, const std::function<void(const RegIssue&)>& p) {
    const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services";
    HKEY h{};
    if (!OpenKey(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY, h)) return;
    std::vector<std::wstring> subs = EnumSubKeys(h);
    RegCloseKey(h);
    for (const auto& svc : subs) {
        std::wstring k = key + L"\\" + svc;
        HKEY hk{};
        if (!OpenKey(HKEY_LOCAL_MACHINE, k, KEY_WOW64_64KEY, hk)) continue;
        ++out.scannedKeys;
        std::wstring img = QueryString(hk, L"ImagePath");
        RegCloseKey(hk);
        if (img.empty()) continue;
        std::wstring exe = ExtractExecutablePath(ExpandRegStrings(img));
        if (exe.empty() || exe.find(L'\\') == std::wstring::npos) continue;
        if (StartsWithI(exe, L"\\SystemRoot\\"))
            exe = std::wstring(L"C:\\Windows") + exe.substr(11);
        if (!FileExists(exe))
            AddIssue(r, out, p, L"HKLM", k, L"ImagePath", L"服务映像文件不存在", RegFixKind::DeleteValue, true);
    }
}

} // namespace

std::wstring ExpandRegStrings(const std::wstring& in) {
    return ExpandEnv(in);
}

std::wstring ExtractExecutablePath(const std::wstring& command) {
    std::wstring s = Trim(command);
    if (s.empty()) return s;
    std::wstring out;
    if (s[0] == L'"') {
        size_t e = s.find(L'"', 1);
        out = (e == std::wstring::npos) ? s.substr(1) : s.substr(1, e - 1);
    } else {
        size_t e = s.find_first_of(L" ,");
        out = (e == std::wstring::npos) ? s : s.substr(0, e);
    }
    return out;
}

RegScanResult RegistryScanner::Scan(const std::vector<int>& categories,
                                    const std::function<void(const RegIssue&)>& progress) const {
    RegScanResult res;
    for (const auto& r : rules_.regRules) {
        if (!categories.empty() &&
            std::find(categories.begin(), categories.end(), r.categoryId) == categories.end())
            continue;
        RunValidator(r, res, progress);
    }
    return res;
}

void RegistryScanner::RunValidator(const RegRule& r, RegScanResult& out,
                                   const std::function<void(const RegIssue&)>& progress) const {
    const std::wstring& v = r.validator;
    if (EqualsI(v, L"R_SHARED_DLLS")) V_SharedDlls(r, out, progress);
    else if (EqualsI(v, L"R_FILE_EXTS")) V_FileExts(r, out, progress);
    else if (EqualsI(v, L"R_ACTIVEX")) V_ActiveX(r, out, progress);
    else if (EqualsI(v, L"R_INTERFACE")) V_Interface(r, out, progress);
    else if (EqualsI(v, L"R_APP_OPENWITH")) V_AppOpenWith(r, out, progress);
    else if (EqualsI(v, L"R_FONTS")) V_Fonts(r, out, progress);
    else if (EqualsI(v, L"R_APP_PATHS")) V_AppPaths(r, out, progress);
    else if (EqualsI(v, L"R_HELP")) V_Help(r, out, progress);
    else if (EqualsI(v, L"R_INSTALLER")) V_Installer(r, out, progress);
    else if (EqualsI(v, L"R_OLDSOFTWARE")) V_OldSoftware(r, out, progress);
    else if (EqualsI(v, L"R_RUNSTARTUP")) V_RunStartup(r, out, progress);
    else if (EqualsI(v, L"R_STARTMENUORDER")) V_StartMenuOrder(r, out, progress);
    else if (EqualsI(v, L"R_MUICACHE")) V_MuiCache(r, out, progress);
    else if (EqualsI(v, L"R_SOUND_EVENTS")) V_SoundEvents(r, out, progress);
    else if (EqualsI(v, L"R_WINDOWS_SERVICES")) V_WindowsServices(r, out, progress);
    else Logger::Instance().Warn(L"未实现的 validator: " + v + L" (" + r.name + L")");
}

} // namespace cm
