#include "scanner/file_scanner.h"
#include "scan/special_handlers.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <winternl.h>
#include <algorithm>
#include <map>

#pragma comment(lib, "ntdll.lib")

namespace cm {

namespace {

// 注册表键是否存在（Detect= 语义）
bool RegKeyExists(const std::wstring& spec) {
    std::wstring s = spec;
    HKEY root = nullptr;
    const wchar_t* rest = nullptr;
    auto strip = [&](const wchar_t* prefix, HKEY h) -> bool {
        size_t n = wcslen(prefix);
        if (_wcsnicmp(s.c_str(), prefix, n) == 0) {
            root = h;
            rest = s.c_str() + n;
            while (*rest == L'\\') ++rest;
            return true;
        }
        return false;
    };
    if (!(strip(L"HKCU", HKEY_CURRENT_USER) || strip(L"HKEY_CURRENT_USER", HKEY_CURRENT_USER) ||
          strip(L"HKLM", HKEY_LOCAL_MACHINE) || strip(L"HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE) ||
          strip(L"HKCR", HKEY_CLASSES_ROOT) || strip(L"HKEY_CLASSES_ROOT", HKEY_CLASSES_ROOT) ||
          strip(L"HKU", HKEY_USERS) || strip(L"HKEY_USERS", HKEY_USERS)))
        return false;
    HKEY h{};
    LONG rc = RegOpenKeyExW(root, rest, 0, KEY_READ, &h);
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(h);
        return true;
    }
    return false;
}

// RtlGetVersion 获取真实系统版本
void GetOsVersion(DWORD& major, DWORD& minor, DWORD& build) {
    major = minor = build = 0;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return;
    using Fn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    Fn fn = reinterpret_cast<Fn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (!fn) return;
    RTL_OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (fn(&vi) == 0) {
        major = vi.dwMajorVersion;
        minor = vi.dwMinorVersion;
        build = vi.dwBuildNumber;
    }
}

bool OsAtLeast(const std::wstring& minVer) {
    DWORD ma, mi, bu;
    GetOsVersion(ma, mi, bu);
    int want[3] = { 0, 0, 0 };
    swscanf_s(minVer.c_str(), L"%d.%d.%d", &want[0], &want[1], &want[2]);
    int have[3] = { static_cast<int>(ma), static_cast<int>(mi), static_cast<int>(bu) };
    for (int i = 0; i < 3; ++i) {
        if (have[i] > want[i]) return true;
        if (have[i] < want[i]) return false;
    }
    return true;
}

std::wstring FirstStaticRoot(const std::wstring& pattern) {
    std::wstring p = ExpandEnv(pattern);
    size_t star = p.find_first_of(L"*?");
    if (star == std::wstring::npos) return p;
    size_t slash = p.rfind(L'\\', star);
    if (slash == std::wstring::npos) return p;
    return p.substr(0, slash);
}

} // namespace

std::vector<std::wstring> ExpandDirPattern(const std::wstring& pattern) {
    std::vector<std::wstring> results;
    std::wstring p = NormalizeSlashes(pattern);
    if (p.empty()) return results;

    std::wstring root;
    size_t start = 0;
    if (p.size() >= 2 && p[1] == L':') {
        root = p.substr(0, 2);
        start = 2;
        while (start < p.size() && p[start] == L'\\') ++start;
    } else if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') {
        size_t s1 = p.find(L'\\', 2);
        if (s1 == std::wstring::npos) return results;
        size_t s2 = p.find(L'\\', s1 + 1);
        if (s2 == std::wstring::npos) { results.push_back(p); return results; }
        root = p.substr(0, s2);
        start = s2 + 1;
    } else {
        root = L".";
        start = 0;
    }

    std::vector<std::wstring> segments;
    std::wstring cur;
    for (size_t i = start; i < p.size(); ++i) {
        if (p[i] == L'\\') {
            if (!cur.empty()) { segments.push_back(cur); cur.clear(); }
        } else cur.push_back(p[i]);
    }
    if (!cur.empty()) segments.push_back(cur);

    std::vector<std::wstring> current{ root };
    for (const auto& seg : segments) {
        std::vector<std::wstring> next;
        if (seg.find_first_of(L"*?") == std::wstring::npos) {
            for (const auto& c : current) next.push_back(JoinPath(c, seg));
        } else {
            for (const auto& c : current) {
                WIN32_FIND_DATAW fd{};
                std::wstring pat = JoinPath(c, seg);
                HANDLE h = FindFirstFileW(pat.c_str(), &fd);
                if (h == INVALID_HANDLE_VALUE) continue;
                do {
                    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    next.push_back(JoinPath(c, fd.cFileName));
                } while (FindNextFileW(h, &fd));
                FindClose(h);
            }
        }
        current.swap(next);
        if (current.empty()) break;
    }
    return current;
}

bool FileScanner::RuleAvailable(const FileRule& r) const {
    for (const auto& d : r.detect) {
        if (!RegKeyExists(ExpandEnv(d))) return false;
    }
    for (const auto& d : r.detectFiles) {
        std::wstring p = ExpandEnv(d);
        if (!FileExists(p) && !DirExists(p)) return false;
    }
    for (const auto& os : r.detectOs) {
        if (!OsAtLeast(os)) return false;
    }
    // SpecialDetect：用规则自身的 include 根路径判断应用是否安装
    if (!r.specialDetect.empty() && !r.includes.empty()) {
        bool anyRoot = false;
        for (const auto& spec : r.includes) {
            std::wstring root = FirstStaticRoot(spec.path);
            if (FileExists(root) || DirExists(root)) { anyRoot = true; break; }
        }
        if (!anyRoot) return false;
    }
    return true;
}

bool FileScanner::IsExcluded(const FileRule& r, const std::wstring& fullPath, bool isDir) const {
    for (const auto& ex : r.excludes) {
        std::wstring dirPattern = ExpandEnv(ex.path);
        std::wstring mask = ex.mask.empty() ? L"*" : ex.mask;
        std::vector<std::wstring> dirs = ExpandDirPattern(dirPattern);
        for (const auto& d : dirs) {
            std::wstring candidate = JoinPath(d, mask);
            if (WildcardMatch(candidate, fullPath)) return true;
            if (isDir && WildcardMatch(JoinPath(d, L"*"), fullPath)) return true;
        }
        // 直接前缀匹配（ExcludeKey 也可能给出完整路径）
        if (WildcardMatch(NormalizeSlashes(dirPattern), fullPath)) return true;
    }
    return false;
}

bool FileScanner::IsProtected(const FileRule& r, const std::wstring& fullPath) const {
    for (const auto& p : rules_.protect) {
        if (p.source != L"system-critical") continue;
        std::wstring root = ExpandEnv(p.pattern);
        if (EqualsI(NormalizeSlashes(root), NormalizeSlashes(fullPath))) return true;
        // 仅当规则未显式指向该保护目录时才拦截
        bool ruleTargets = false;
        for (const auto& inc : r.includes) {
            if (StartsWithI(NormalizeSlashes(ExpandEnv(inc.path)), NormalizeSlashes(root))) {
                ruleTargets = true;
                break;
            }
        }
        if (!ruleTargets && StartsWithI(NormalizeSlashes(fullPath), NormalizeSlashes(root) + L"\\"))
            return true;
    }
    return false;
}

void FileScanner::EnumerateDir(const FileRule& r, const FileKeySpec& spec, const std::wstring& dir,
                               int depth, ScanResult& out,
                               const std::function<void(const ScanItem&)>& progress) const {
    if (depth > 64) return;
    std::vector<std::wstring> masks = Split(spec.mask, L';');
    if (masks.empty()) masks.push_back(L"*");
    for (const auto& maskRaw : masks) {
        std::wstring mask = Trim(maskRaw);
        if (mask.empty()) continue;
        std::wstring pattern = JoinPath(dir, mask);
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr,
                                    FIND_FIRST_EX_LARGE_FETCH);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            bool reparse = IsReparsePoint(L"", fd.dwFileAttributes);
            std::wstring full = JoinPath(dir, fd.cFileName);

            if (isDir) {
                if (reparse) continue;                      // 不跟随重解析点
                if (skipDownloads_ && IsDownloadsPath(full)) continue;
                if (r.excludes.size() && IsExcluded(r, full, true)) continue;
                if (spec.recurse) EnumerateDir(r, spec, full, depth + 1, out, progress);
                if (spec.removeSelf) {
                    ScanItem it;
                    it.ruleId = r.id; it.ruleName = r.name; it.group = r.group;
                    it.categoryId = r.categoryId; it.path = full; it.size = 0; it.isDir = true;
                    if (!IsProtected(r, full)) {
                        out.items.push_back(it);
                        if (progress) progress(it);
                    }
                }
                continue;
            }

            if (r.excludes.size() && IsExcluded(r, full, false)) continue;
            if (IsProtected(r, full)) continue;

            ScanItem it;
            it.ruleId = r.id; it.ruleName = r.name; it.group = r.group;
            it.categoryId = r.categoryId; it.path = full;
            ULARGE_INTEGER sz;
            sz.HighPart = fd.nFileSizeHigh;
            sz.LowPart = fd.nFileSizeLow;
            it.size = sz.QuadPart;
            it.isDir = false;
            out.items.push_back(it);
            if (progress) progress(it);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

void FileScanner::ScanRule(const FileRule& r, ScanResult& out,
                           const std::function<void(const ScanItem&)>& progress) const {
    if (!RuleAvailable(r)) return;

    auto scanSpec = [&](const FileKeySpec& spec) {
        std::wstring expanded = ExpandEnv(spec.path);
        std::vector<std::wstring> dirs = ExpandDirPattern(expanded);
        for (const auto& d : dirs) {
            if (skipDownloads_ && IsDownloadsPath(d)) continue;
            if (!DirExists(d)) continue;
            EnumerateDir(r, spec, d, 0, out, progress);
        }
    };

    for (const auto& spec : r.includes) scanSpec(spec);

    for (const auto& sk : r.specialKeys) {
        std::vector<FileKeySpec> specs;
        std::vector<std::wstring> regKeys;
        std::vector<SpecialAction> actions;
        if (!ExpandSpecialKey(sk, specs, regKeys, actions)) {
            Logger::Instance().Warn(L"未知 SpecialKey: " + sk + L" (" + r.name + L")");
            continue;
        }
        for (const auto& spec : specs) scanSpec(spec);

        std::vector<std::wstring> validated;
        if (ScanSpecialValidator(sk, validated)) {
            for (const auto& p : validated) {
                if (skipDownloads_ && IsDownloadsPath(p)) continue;
                if (r.excludes.size() && IsExcluded(r, p, false)) continue;
                if (IsProtected(r, p)) continue;
                ScanItem it;
                it.ruleId = r.id;
                it.ruleName = r.name;
                it.group = r.group;
                it.categoryId = r.categoryId;
                it.path = p;
                it.size = FileSizeBytes(p);
                it.isDir = false;
                out.items.push_back(it);
                if (progress) progress(it);
            }
        }
    }
}

ScanResult FileScanner::Scan(const std::vector<int>& categories,
                             const std::function<void(const ScanItem&)>& progress,
                             bool includeNonDefault) const {
    ScanResult res;
    std::map<int, CategoryStat> stats;

    for (const auto& r : rules_.fileRules) {
        if (!categories.empty() &&
            std::find(categories.begin(), categories.end(), r.categoryId) == categories.end())
            continue;
        if (!includeNonDefault && !r.defaultChecked) continue;

        size_t before = res.items.size();
        ScanRule(r, res, progress);
        size_t added = res.items.size() - before;
        if (added) {
            CategoryStat& st = stats[r.categoryId];
            st.categoryId = r.categoryId;
            st.group = r.group;
            st.ruleCount += 1;
            st.itemCount += static_cast<int>(added);
            for (size_t i = before; i < res.items.size(); ++i) {
                st.bytes += res.items[i].size;
                res.totalBytes += res.items[i].size;
            }
        }
    }
    for (auto& kv : stats) res.categories.push_back(kv.second);
    return res;
}

} // namespace cm
