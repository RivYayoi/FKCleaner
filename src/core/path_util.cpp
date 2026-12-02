#include "core/path_util.h"
#include "core/text.h"

#include <shlwapi.h>
#include <shlobj.h>
#pragma comment(lib, "shlwapi.lib")

namespace cm {

std::wstring ExpandEnv(const std::wstring& in) {
    if (in.empty()) return in;
    DWORD need = ExpandEnvironmentStringsW(in.c_str(), nullptr, 0);
    if (need == 0) return in;
    std::wstring out(need, L'\0');
    DWORD got = ExpandEnvironmentStringsW(in.c_str(), &out[0], need);
    if (got == 0) return in;
    out.resize(got > 0 ? got - 1 : 0);
    return out;
}

bool FileExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool IsReparsePoint(const std::wstring&, DWORD attrs) {
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::wstring NormalizeSlashes(const std::wstring& in) {
    std::wstring r = in;
    for (wchar_t& c : r)
        if (c == L'/') c = L'\\';
    return r;
}

std::wstring GetFileNamePart(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? path : path.substr(p + 1);
}

std::wstring GetDirectoryPart(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? std::wstring() : path.substr(0, p);
}

bool WildcardMatch(const std::wstring& pattern, const std::wstring& path) {
    std::wstring p = NormalizeSlashes(pattern);
    std::wstring s = NormalizeSlashes(path);
    return PathMatchSpecW(s.c_str(), p.c_str()) != FALSE;
}

uint64_t FileSizeBytes(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return 0;
    ULARGE_INTEGER u;
    u.HighPart = fad.nFileSizeHigh;
    u.LowPart = fad.nFileSizeLow;
    return u.QuadPart;
}

bool IsAdminPath(const std::wstring& path) {
    const wchar_t* prefixes[] = {
        L"%windir%", L"%systemroot%", L"%programfiles%", L"%programfiles(x86)%",
        L"%commonprogramfiles%", L"%commonappdata%", L"%allusersprofile%", L"%systemdrive%"
    };
    for (const wchar_t* p : prefixes)
        if (StartsWithI(path, p)) return true;
    return false;
}

bool IsDownloadsPath(const std::wstring& path) {
    std::wstring p = ToLower(NormalizeSlashes(path));
    // 当前用户与公共下载目录（支持被重定向的情况）
    const KNOWNFOLDERID* ids[] = { &FOLDERID_Downloads, &FOLDERID_PublicDownloads };
    for (const KNOWNFOLDERID* id : ids) {
        PWSTR kf = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(*id, 0, nullptr, &kf))) {
            std::wstring root = ToLower(NormalizeSlashes(kf));
            CoTaskMemFree(kf);
            if (!root.empty() && p.size() >= root.size() && p.compare(0, root.size(), root) == 0 &&
                (p.size() == root.size() || p[root.size()] == L'\\'))
                return true;
        }
    }
    // 任意用户配置：X:\Users\<name>\Downloads[\...]
    size_t u = p.find(L"\\users\\");
    if (u != std::wstring::npos) {
        size_t nameStart = u + 7;
        size_t nameEnd = p.find(L'\\', nameStart);
        if (nameEnd == std::wstring::npos) return false;
        static const std::wstring kDown = L"\\downloads";
        if (p.compare(nameEnd, kDown.size(), kDown) == 0) {
            size_t after = nameEnd + kDown.size();
            if (after == p.size() || p[after] == L'\\') return true;
        }
    }
    return false;
}

} // namespace cm
