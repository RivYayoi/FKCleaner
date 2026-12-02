#include "backup/registry_backup.h"
#include "cleaner/quarantine.h"
#include "core/path_util.h"
#include "core/text.h"

#include <windows.h>
#include <shlobj.h>
#include <fstream>
#include <vector>

namespace cm {

namespace {

struct ScopeDef {
    const wchar_t* name;
    HKEY root;
    const wchar_t* sub;
};

const ScopeDef kScopes[] = {
    { L"HKCU", HKEY_CURRENT_USER, nullptr },
    { L"HKLM\\SOFTWARE", HKEY_LOCAL_MACHINE, L"SOFTWARE" },
    { L"HKLM\\SYSTEM", HKEY_LOCAL_MACHINE, L"SYSTEM" },
    { L"HKLM\\SAM", HKEY_LOCAL_MACHINE, L"SAM" },
    { L"HKLM\\SECURITY", HKEY_LOCAL_MACHINE, L"SECURITY" },
};

const ScopeDef* FindScope(const std::wstring& scope) {
    for (const auto& s : kScopes)
        if (EqualsI(scope, s.name)) return &s;
    return nullptr;
}

bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

bool IsElevatedNow() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    bool elevated = GetTokenInformation(token, TokenElevation, &el, sz, &sz) && el.TokenIsElevated;
    CloseHandle(token);
    return elevated;
}

std::wstring Stamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf_s(buf, L"%04d%02d%02d_%02d%02d%02d", st.wYear, st.wMonth, st.wDay,
               st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring FileLabel(const std::wstring& scope) {
    std::wstring out = scope;
    for (auto& c : out)
        if (c == L'\\') c = L'_';
    return out;
}

unsigned long long FileSize(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fd{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fd)) return 0;
    return (static_cast<unsigned long long>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
}

std::string JsonEscape(const std::wstring& s) {
    std::string u = ToUtf8(s);
    std::string o;
    for (char c : u) {
        if (c == '\\' || c == '"') { o.push_back('\\'); o.push_back(c); }
        else o.push_back(c);
    }
    return o;
}

bool RunQuiet(const std::wstring& cmd) {
    STARTUPINFOW si{ sizeof(si) };
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring mut = cmd;
    if (!CreateProcessW(nullptr, &mut[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code == 0;
}

} // namespace

bool IsKnownRegistryScope(const std::wstring& scope) {
    return FindScope(scope) != nullptr;
}

std::vector<std::wstring> DefaultBackupScopes() {
    return { L"HKCU", L"HKLM\\SOFTWARE", L"HKLM\\SYSTEM" };
}

RegistryBackupResult CreateRegistryBackup(const std::wstring& baseDir,
                                          const std::vector<std::wstring>& scopes) {
    RegistryBackupResult res;
    EnablePrivilege(SE_BACKUP_NAME);
    const bool elevated = IsElevatedNow();

    res.dir = JoinPath(baseDir, Stamp());
    SHCreateDirectoryExW(nullptr, res.dir.c_str(), nullptr);

    for (const auto& scope : scopes) {
        const ScopeDef* def = FindScope(scope);
        if (!def) {
            res.errors.push_back(L"未知范围: " + scope);
            continue;
        }
        std::wstring file = JoinPath(res.dir, FileLabel(scope) + L".hiv");
        HKEY h{};
        REGSAM access = KEY_READ | KEY_WOW64_64KEY;
        if (def->sub) {
            if (RegOpenKeyExW(def->root, def->sub, 0, access, &h) != ERROR_SUCCESS) {
                res.errors.push_back(std::wstring(L"无法打开 ") + def->name);
                if (!elevated) res.needAdmin = true;
                continue;
            }
        } else {
            h = def->root;
        }
        LONG rc = RegSaveKeyExW(h, file.c_str(), nullptr, REG_LATEST_FORMAT);
        if (def->sub) RegCloseKey(h);
        bool saved = (rc == ERROR_SUCCESS);
        if (!saved) {
            DeleteFileW(file.c_str());
            // 无 SeBackupPrivilege 时回退到 reg.exe export（.reg 文本，非管理员可用）
            std::wstring regFile = JoinPath(res.dir, FileLabel(scope) + L".reg");
            std::wstring cmd = L"reg.exe export \"" + scope + L"\" \"" + regFile + L"\" /y";
            if (RunQuiet(cmd)) {
                file = regFile;
                saved = true;
            }
        }
        if (!saved) {
            res.errors.push_back(std::wstring(L"备份失败 ") + def->name + L" (错误 " +
                                 std::to_wstring(rc) + L")");
            if (!elevated && (rc == ERROR_ACCESS_DENIED || rc == ERROR_PRIVILEGE_NOT_HELD))
                res.needAdmin = true;
            DeleteFileW(file.c_str());
            continue;
        }
        RegistryBackupEntry e;
        e.scope = scope;
        e.file = file;
        e.bytes = FileSize(file);
        e.sha256 = Sha256File(file);
        res.entries.push_back(e);
    }

    if (!res.entries.empty()) {
        std::string json = "{\"time\":\"" + ToUtf8(Stamp()) + "\",\"entries\":[";
        for (size_t i = 0; i < res.entries.size(); ++i) {
            const auto& e = res.entries[i];
            json += "{\"scope\":\"" + JsonEscape(e.scope) + "\",\"file\":\"" +
                    JsonEscape(GetFileNamePart(e.file)) + "\",\"bytes\":" +
                    std::to_string(e.bytes) + ",\"sha256\":\"" + ToUtf8(e.sha256) + "\"}";
            if (i + 1 < res.entries.size()) json += ",";
        }
        json += "]}";
        std::ofstream f(JoinPath(res.dir, L"manifest.json").c_str(), std::ios::binary);
        if (f) f.write(json.data(), static_cast<std::streamsize>(json.size()));
        res.ok = res.errors.empty();
    }
    return res;
}

bool RestoreRegistryBackup(const std::wstring& hiveFile, const std::wstring& scope,
                           std::wstring& err) {    if (!FileExists(hiveFile)) { err = L"备份文件不存在: " + hiveFile; return false; }
    // .reg 文本备份走 reg import（非管理员可还原 HKCU）
    if (EndsWithI(hiveFile, L".reg")) {
        if (!RunQuiet(L"reg.exe import \"" + hiveFile + L"\"")) { err = L"reg import 失败"; return false; }
        return true;
    }
    const ScopeDef* def = FindScope(scope);
    if (!def) { err = L"未知范围: " + scope; return false; }
    if (!EnablePrivilege(SE_RESTORE_NAME)) { err = L"无法启用还原特权"; return false; }

    HKEY h{};
    if (def->sub) {
        if (RegOpenKeyExW(def->root, def->sub, 0, KEY_WRITE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) {
            err = std::wstring(L"无法打开 ") + def->name;
            return false;
        }
    } else {
        h = def->root;
    }
    LONG rc = RegRestoreKeyW(h, hiveFile.c_str(), 0);
    if (def->sub) RegCloseKey(h);
    if (rc != ERROR_SUCCESS) {
        err = std::wstring(L"还原失败 ") + def->name + L" (错误 " + std::to_wstring(rc) + L")";
        return false;
    }
    return true;
}

namespace {

std::wstring InferScopeFromFile(const std::wstring& file) {
    std::wstring name = GetFileNamePart(file);
    size_t dot = name.rfind(L'.');
    if (dot != std::wstring::npos) name = name.substr(0, dot);
    if (EqualsI(name, L"HKCU")) return L"HKCU";
    const std::wstring prefix = L"HKLM_";
    if (name.size() > prefix.size() &&
        _wcsnicmp(name.c_str(), prefix.c_str(), prefix.size()) == 0)
        return L"HKLM\\" + name.substr(prefix.size());
    return std::wstring();
}

void CollectHiveFiles(const std::wstring& dir, const wchar_t* pattern, std::vector<std::wstring>& out) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(JoinPath(dir, pattern).c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        out.push_back(JoinPath(dir, fd.cFileName));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

} // namespace

RegistryRestoreResult RestoreRegistrySnapshot(const std::wstring& dir) {
    RegistryRestoreResult res;
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        res.errors.push_back(L"备份目录不存在: " + dir);
        res.failed = 1;
        return res;
    }
    std::vector<std::wstring> files;
    CollectHiveFiles(dir, L"*.hiv", files);
    CollectHiveFiles(dir, L"*.reg", files);
    if (files.empty()) {
        res.errors.push_back(L"目录内没有 .hiv/.reg 备份");
        res.failed = 1;
        return res;
    }
    for (const auto& f : files) {
        std::wstring scope = InferScopeFromFile(f);
        if (scope.empty()) {
            res.errors.push_back(L"无法识别范围: " + GetFileNamePart(f));
            ++res.failed;
            continue;
        }
        std::wstring err;
        if (RestoreRegistryBackup(f, scope, err)) {
            ++res.restored;
        } else {
            ++res.failed;
            res.errors.push_back(err);
        }
    }
    return res;
}

} // namespace cm
