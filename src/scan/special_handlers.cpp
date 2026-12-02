#include "scan/special_handlers.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <algorithm>
#include <set>
#include <fstream>

namespace cm {

namespace {

void AddSpec(std::vector<FileKeySpec>& out, const std::wstring& path, const std::wstring& mask,
             bool recurse, bool removeSelf = false) {
    FileKeySpec s;
    s.path = path;
    s.mask = mask;
    s.recurse = recurse;
    s.removeSelf = removeSelf;
    s.raw = path + L"|" + mask + (recurse ? L"|RECURSE" : L"") + (removeSelf ? L"|REMOVESELF" : L"");
    out.push_back(s);
}

std::vector<std::wstring> ChromiumRoots(const std::wstring& family) {
    if (family == L"CHROME")
        return { L"%LocalAppData%\\Google\\Chrome\\User Data",
                 L"%LocalAppData%\\Google\\Chrome Beta\\User Data",
                 L"%LocalAppData%\\Google\\Chrome SxS\\User Data" };
    if (family == L"EDGE_CHROMIUM") return { L"%LocalAppData%\\Microsoft\\Edge\\User Data" };
    if (family == L"BRAVE") return { L"%LocalAppData%\\BraveSoftware\\Brave-Browser\\User Data" };
    if (family == L"VIVALDI") return { L"%LocalAppData%\\Vivaldi\\User Data" };
    if (family == L"OPERA")
        return { L"%AppData%\\Opera Software\\Opera Stable", L"%LocalAppData%\\Opera Software\\Opera Stable" };
    if (family == L"OPERA_GX")
        return { L"%AppData%\\Opera Software\\Opera GX Stable", L"%LocalAppData%\\Opera Software\\Opera GX Stable" };
    if (family == L"AVAST_SECURE_BROWSER") return { L"%LocalAppData%\\AVAST Software\\Browser\\User Data" };
    if (family == L"AVG_SECURE_BROWSER") return { L"%LocalAppData%\\AVG\\Browser\\User Data" };
    if (family == L"CCLEANER") return { L"%LocalAppData%\\CCleaner Browser\\User Data" };
    return {};
}

bool ChromiumItem(const std::wstring& family, const std::wstring& item,
                  std::vector<FileKeySpec>& files, std::vector<SpecialAction>& actions) {
    std::vector<std::wstring> roots = ChromiumRoots(family);
    if (roots.empty()) return false;
    const bool opera = (family == L"OPERA" || family == L"OPERA_GX");

    if (item == L"CACHE") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*\\Cache", L"*", true);
            AddSpec(files, r + L"\\*\\Code Cache", L"*", true);
            AddSpec(files, r + L"\\*\\GPUCache", L"*", true);
            AddSpec(files, r + L"\\*\\Media Cache", L"*", true);
            AddSpec(files, r + L"\\*\\ShaderCache", L"*", true);
            AddSpec(files, r + L"\\*\\Service Worker\\CacheStorage", L"*", true);
        }
        return true;
    }
    if (item == L"COOKIES") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*\\Network", L"Cookies*", false);
            AddSpec(files, r + L"\\*", L"Cookies", false);
            AddSpec(files, r + L"\\*", L"Cookies-journal", false);
        }
        if (opera) AddSpec(files, L"%AppData%\\Opera Software\\Opera Stable", L"cookies4.dat", false);
        return true;
    }
    if (item == L"HISTORY") {
        for (const auto& r : roots) {
            for (const wchar_t* m : { L"History", L"History-journal", L"Top Sites", L"Visited Links" })
                AddSpec(files, r + L"\\*", m, false);
        }
        if (opera) AddSpec(files, L"%AppData%\\Opera Software\\Opera Stable", L"global_history.dat", false);
        return true;
    }
    if (item == L"SESSION") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*\\Sessions", L"*", true);
            for (const wchar_t* m : { L"Current Session", L"Current Tabs", L"Last Session", L"Last Tabs" })
                AddSpec(files, r + L"\\*", m, false);
        }
        if (opera) AddSpec(files, L"%AppData%\\Opera Software\\Opera Stable\\sessions", L"*", true);
        return true;
    }
    if (item == L"FORM") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"Web Data", false);
        if (opera) AddSpec(files, L"%AppData%\\Opera Software\\Opera Stable", L"formhistory.dat", false);
        return true;
    }
    if (item == L"PASSWORD") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*", L"Login Data", false);
            AddSpec(files, r + L"\\*", L"Login Data-journal", false);
        }
        if (opera) AddSpec(files, L"%AppData%\\Opera Software\\Opera Stable", L"wand.dat", false);
        return true;
    }
    if (item == L"DOWNLOAD" || item == L"DOWNLOAD_HISTORY") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"History", false);
        if (opera) AddSpec(files, L"%AppData%\\Opera Software\\Opera Stable", L"downloads.dat", false);
        return true;
    }
    if (item == L"SET_ASIDE_TABS") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*\\Sessions", L"*", true);
        return true;
    }
    if (item == L"SAVED_CARDS") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"Web Data", false);
        return true;
    }
    if (item == L"LAST_DOWNLOAD_LOCATION") {
        for (const auto& r : roots) actions.push_back(SpecialAction{ SpecialActionType::ResetBrowserDownloadDir, r });
        return true;
    }
    if (item == L"COMPACT_DATABASES") {
        return true; // SQLite VACUUM：无 SQLite 链接，作为已知动作跳过
    }
    if (item == L"RECENTLY_TYPED_URLS") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"History", false);
        return true;
    }
    if (item == L"WEBSITE_ICONS") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"Favicons", false);
        return true;
    }
    return false;
}

bool MozillaItem(const std::wstring& family, const std::wstring& item,
                 std::vector<FileKeySpec>& files, std::vector<SpecialAction>&) {
    const bool tb = (family == L"THUNDERBIRD");
    std::vector<std::wstring> roots = tb
        ? std::vector<std::wstring>{ L"%AppData%\\Thunderbird\\Profiles", L"%LocalAppData%\\Thunderbird\\Profiles" }
        : std::vector<std::wstring>{ L"%AppData%\\Mozilla\\Firefox\\Profiles",
                                     L"%LocalAppData%\\Mozilla\\Firefox\\Profiles" };

    if (item == L"CACHE") {
        for (const auto& r : roots) {
            for (const wchar_t* d : { L"cache2", L"startupCache", L"shader-cache", L"thumbnails", L"OfflineCache" })
                AddSpec(files, r + L"\\*\\" + d, L"*", true);
        }
        return true;
    }
    if (item == L"COOKIES") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"cookies.sqlite*", false);
        return true;
    }
    if (item == L"HISTORY") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*", L"places.sqlite*", false);
            AddSpec(files, r + L"\\*", L"favicons.sqlite*", false);
        }
        return true;
    }
    if (item == L"FORM") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"formhistory.sqlite*", false);
        return true;
    }
    if (item == L"PASSWORD") {
        for (const auto& r : roots) {
            for (const wchar_t* m : { L"logins.json", L"logins-backup.json", L"key4.db", L"key3.db" })
                AddSpec(files, r + L"\\*", m, false);
        }
        return true;
    }
    if (item == L"SESSION") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*\\sessionstore-backups", L"*", true);
            AddSpec(files, r + L"\\*", L"sessionstore.jsonlz4", false);
        }
        return true;
    }
    if (item == L"DOWNLOAD") {
        for (const auto& r : roots) AddSpec(files, r + L"\\*", L"downloads.sqlite*", false);
        return true;
    }
    if (item == L"BOOKMARKS") {
        for (const auto& r : roots) {
            AddSpec(files, r + L"\\*\\bookmarkbackups", L"*", true);
            AddSpec(files, r + L"\\*", L"bookmarks.html", false);
        }
        return true;
    }
    if (item == L"SITE_PREFERENCES") {
        for (const auto& r : roots) {
            for (const wchar_t* m : { L"permissions.sqlite*", L"content-prefs.sqlite*", L"xulstore.json" })
                AddSpec(files, r + L"\\*", m, false);
        }
        return true;
    }
    if (item == L"GOOGLE_TOOLBAR") {
        AddSpec(files, L"%LocalAppData%\\Google\\GoogleToolbarData", L"*", true);
        return true;
    }
    if (item == L"CRASH_REPORTS") {
        AddSpec(files, L"%AppData%\\Mozilla\\Firefox\\Crash Reports", L"*", true);
        AddSpec(files, L"%LocalAppData%\\Mozilla\\Firefox\\Crash Reports", L"*", true);
        return true;
    }
    if (item == L"LAST_DOWNLOAD_LOCATION" || item == L"COMPACT_DATABASES") {
        return true;
    }
    return false;
}

bool SystemItem(const std::wstring& key, std::vector<FileKeySpec>& files,
                std::vector<std::wstring>& regs, std::vector<SpecialAction>& actions) {
    if (key == L"N_TEMP_DIRS") {
        AddSpec(files, L"%TEMP%", L"*", true);
        AddSpec(files, L"%SystemRoot%\\Temp", L"*", true);
        return true;
    }
    if (key == L"N_TEMP_RECYCLEBIN") { actions.push_back({ SpecialActionType::EmptyRecycleBin, L"" }); return true; }
    if (key == L"N_TEMP_CLIPBOARD") { actions.push_back({ SpecialActionType::ClearClipboard, L"" }); return true; }
    if (key == L"N_EX_PREFETCH") { AddSpec(files, L"%SystemRoot%\\Prefetch", L"*.pf", false); return true; }
    if (key == L"N_EX_HOTFIX") {
        AddSpec(files, L"%SystemRoot%", L"$NtUninstallKB*", false, true);
        AddSpec(files, L"%SystemRoot%\\SoftwareDistribution\\Download", L"*", true);
        return true;
    }
    if (key == L"N_EX_JUMP_LISTS") {
        AddSpec(files, L"%AppData%\\Microsoft\\Windows\\Recent\\AutomaticDestinations", L"*", false);
        AddSpec(files, L"%AppData%\\Microsoft\\Windows\\Recent\\CustomDestinations", L"*", false);
        return true;
    }
    if (key == L"N_EX_WINDOWS_EVENT_LOGS") {
        AddSpec(files, L"%SystemRoot%\\System32\\winevt\\Logs", L"*.evtx", false);
        return true;
    }
    if (key == L"N_EX_DNS_CACHE") { actions.push_back({ SpecialActionType::FlushDns, L"" }); return true; }
    if (key == L"N_EX_WIPEFREESPACE" || key == L"N_EX_WIPE_MFT_FREE_SPACE") {
        actions.push_back({ SpecialActionType::WipeFreeSpace, L"" });
        return true;
    }
    if (key == L"N_EX_ENVIRONMENT_PATH") {
        actions.push_back({ SpecialActionType::CleanEnvironmentPath, L"" });
        return true;
    }
    if (key == L"N_EX_CUSTOMFOLDERS") return true; // 用户自定义目录，未配置时无条目
    if (key == L"N_WINDOWS_DEFENDER_BACKUP") {
        AddSpec(files, L"%ProgramData%\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory", L"*", true);
        AddSpec(files, L"%ProgramData%\\Microsoft\\Windows Defender\\Scans\\History\\Results\\Resource", L"*", true);
        return true;
    }
    if (key == L"F_DESKTOP" || key == L"F_STARTMENU") return true; // 校验型，见 ScanSpecialValidator
    if (key == L"N_INT_TEMP") {
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\INetCache", L"*", true);
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\Temporary Internet Files", L"*", true);
        return true;
    }
    if (key == L"N_INT_COOKIES") {
        AddSpec(files, L"%AppData%\\Microsoft\\Windows\\Cookies", L"*", true);
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\INetCookies", L"*", true);
        return true;
    }
    if (key == L"N_INT_PASSWORD") {
        AddSpec(files, L"%AppData%\\Microsoft\\Credentials", L"*", false);
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Credentials", L"*", false);
        AddSpec(files, L"%AppData%\\Microsoft\\Vault", L"*", true);
        return true;
    }
    if (key == L"N_INT_AUTOCOMPLETE") {
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\History", L"*", true);
        regs.push_back(L"HKCU\\Software\\Microsoft\\Internet Explorer\\TypedURLs");
        return true;
    }
    if (key == L"N_INT_INDEXDAT") {
        for (const wchar_t* d : { L"%LocalAppData%\\Microsoft\\Windows\\INetCache",
                                  L"%AppData%\\Microsoft\\Windows\\Cookies",
                                  L"%LocalAppData%\\Microsoft\\Windows\\History" })
            AddSpec(files, d, L"index.dat", false);
        return true;
    }
    if (key == L"N_EDGE_TEMP") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\Cache", L"*", true);
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\TempState", L"*", true);
        return true;
    }
    if (key == L"N_EDGE_COOKIES") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default", L"Cookies*", false);
        return true;
    }
    if (key == L"N_EDGE_HISTORY") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default", L"History*", false);
        return true;
    }
    if (key == L"N_EDGE_SESSION" || key == L"N_EDGE_SET_ASIDE_TABS") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default\\Sessions", L"*", true);
        return true;
    }
    if (key == L"N_EDGE_DOWNLOAD_HISTORY") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default", L"History*", false);
        return true;
    }
    if (key == L"N_EDGE_SAVED_CARDS") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default", L"Web Data", false);
        return true;
    }
    if (key == L"N_EDGE_FORM") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default", L"Web Data", false);
        return true;
    }
    if (key == L"N_EDGE_PASSWORD") {
        AddSpec(files, L"%LocalAppData%\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\\AC\\#!001\\MicrosoftEdge\\User\\Default", L"Login Data", false);
        return true;
    }
    if (key == L"N_INT_HISTORY") {
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\History", L"*", true);
        return true;
    }
    if (key == L"N_INT_LAST_DOWNLOAD_LOCATION") {
        regs.push_back(L"HKCU\\Software\\Microsoft\\Internet Explorer\\Download|Directory");
        return true;
    }
    if (key == L"N_INT_PREFETCH") {
        AddSpec(files, L"%SystemRoot%\\Prefetch", L"*.pf", false);
        return true;
    }
    if (key == L"N_EX_RECENTDOCS") {
        AddSpec(files, L"%AppData%\\Microsoft\\Windows\\Recent", L"*.lnk", false);
        AddSpec(files, L"%AppData%\\Microsoft\\Windows\\Recent", L"*.url", false);
        return true;
    }
    if (key == L"N_EX_THUMBNAIL_CACHE") {
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\Explorer", L"thumbcache_*.db", false);
        AddSpec(files, L"%LocalAppData%\\Microsoft\\Windows\\Explorer", L"iconcache_*.db", false);
        return true;
    }
    if (key == L"N_EX_NETWORK_PASSWORDS") {
        AddSpec(files, L"%AppData%\\Microsoft\\Network\\Connections\\Pbk", L"*.pbk", false);
        regs.push_back(L"HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Network\\Persistent Connections");
        return true;
    }
    if (key == L"N_SAFARI_HISTORY") {
        AddSpec(files, L"%LocalAppData%\\Apple Computer\\Safari", L"History.plist", false);
        return true;
    }
    if (key == L"N_OFFICE_MRU") {
        static const wchar_t* versions[] = { L"8.0", L"9.0", L"10.0", L"11.0", L"12.0", L"14.0", L"15.0", L"16.0" };
        static const wchar_t* apps[] = { L"Word", L"Excel", L"PowerPoint", L"Access", L"Publisher" };
        for (const wchar_t* v : versions)
            for (const wchar_t* a : apps)
                regs.push_back(std::wstring(L"HKCU\\Software\\Microsoft\\Office\\") + v + L"\\" + a + L"\\File MRU");
        return true;
    }
    if (key == L"N_FLASH_COOKIES") {
        AddSpec(files, L"%AppData%\\Macromedia\\Flash Player\\#SharedObjects", L"*", true);
        AddSpec(files, L"%AppData%\\Macromedia\\Flash Player\\macromedia.com\\support\\flashplayer\\sys", L"*", true);
        return true;
    }
    if (key == L"N_WINDOWS_DEFENDER_QUARANTINE") {
        AddSpec(files, L"%ProgramData%\\Microsoft\\Windows Defender\\Quarantine", L"*", true);
        return true;
    }
    if (key == L"N_AMAZON_PRIME_CACHE") {
        AddSpec(files, L"%LocalAppData%\\Amazon\\Prime Video", L"*", true);
        AddSpec(files, L"%LocalAppData%\\Amazon\\PrimeVideo", L"*", true);
        return true;
    }
    if (key == L"N_SPOTIFY_MUSIC_CACHE") { AddSpec(files, L"%LocalAppData%\\Spotify\\Storage", L"*", true); return true; }
    if (key == L"N_SPOTIFY_DATA_CACHE") { AddSpec(files, L"%LocalAppData%\\Spotify\\Data", L"*", true); return true; }
    if (key == L"N_SPOTIFY_OFFLINE_SONGS") {
        AddSpec(files, L"%LocalAppData%\\Spotify\\Users", L"offline.bnk", true);
        return true;
    }
    if (key == L"N_BANDICAM") {
        AddSpec(files, L"%LocalAppData%\\Bandicam", L"*", true);
        AddSpec(files, L"%TEMP%", L"Bandicam*", false);
        return true;
    }
    if (key == L"N_SAFARI_COOKIES") {
        AddSpec(files, L"%LocalAppData%\\Apple Computer\\Safari", L"Cookies.plt", false);
        return true;
    }
    if (key == L"N_SAFARI_PASSWORD") {
        AddSpec(files, L"%LocalAppData%\\Apple Computer\\Safari", L"FormValues.plist", false);
        return true;
    }
    return false;
}

std::wstring ReadFileText(const std::wstring& path, bool& ok) {
    std::ifstream f(path.c_str(), std::ios::binary);
    ok = static_cast<bool>(f);
    if (!ok) return std::wstring();
    std::string b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return ToWide(b, CP_UTF8);
}

bool WriteFileText(const std::wstring& path, const std::wstring& text) {
    std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
    if (!f) return false;
    std::string u = ToUtf8(text);
    f.write(u.data(), static_cast<std::streamsize>(u.size()));
    return static_cast<bool>(f);
}

// 把 "default_directory" 的值清空，保持 JSON 合法
bool ResetDownloadDirInPrefs(const std::wstring& prefsPath, bool& changed) {
    changed = false;
    bool ok = false;
    std::wstring t = ReadFileText(prefsPath, ok);
    if (!ok || t.empty()) return false;
    const std::wstring key = L"\"default_directory\"";
    size_t pos = 0;
    bool any = false;
    while ((pos = t.find(key, pos)) != std::wstring::npos) {
        size_t colon = t.find(L':', pos + key.size());
        if (colon == std::wstring::npos) break;
        size_t q1 = t.find(L'"', colon + 1);
        if (q1 == std::wstring::npos) break;
        size_t q2 = t.find(L'"', q1 + 1);
        if (q2 == std::wstring::npos) break;
        t.erase(q1, q2 - q1 + 1);
        t.insert(q1, L"\"\"");
        any = true;
        pos = q1 + 2;
    }
    if (any) changed = WriteFileText(prefsPath, t);
    return changed;
}

void CollectLnk(const std::wstring& dir, std::vector<std::wstring>& out, int depth) {
    if (depth > 32) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(JoinPath(dir, L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = JoinPath(dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) CollectLnk(full, out, depth + 1);
        } else if (EndsWithI(fd.cFileName, L".lnk")) {
            out.push_back(full);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool ShortcutTargetMissing(const std::wstring& lnk) {
    IShellLinkW* link = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW,
                                  reinterpret_cast<void**>(&link));
    if (FAILED(hr) || !link) return false;
    IPersistFile* pf = nullptr;
    hr = link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&pf));
    bool broken = false;
    if (SUCCEEDED(hr) && pf) {
        if (SUCCEEDED(pf->Load(lnk.c_str(), STGM_READ))) {
            wchar_t target[MAX_PATH]{};
            WIN32_FIND_DATAW fd{};
            if (SUCCEEDED(link->GetPath(target, MAX_PATH, &fd, SLGP_RAWPATH))) {
                if (target[0] == 0) broken = true;
                else if (!FileExists(target) && !DirExists(target)) broken = true;
            }
        }
        pf->Release();
    }
    link->Release();
    return broken;
}

bool RunProcess(const std::wstring& cmd) {
    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    std::wstring mut = cmd;
    if (!CreateProcessW(nullptr, &mut[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code == 0;
}

} // namespace

bool IsKnownSpecialKey(const std::wstring& key) {
    std::vector<FileKeySpec> f;
    std::vector<std::wstring> r;
    std::vector<SpecialAction> a;
    return ExpandSpecialKey(key, f, r, a);
}

bool ExpandSpecialKey(const std::wstring& key,
                      std::vector<FileKeySpec>& files,
                      std::vector<std::wstring>& regKeys,
                      std::vector<SpecialAction>& actions) {
    static const wchar_t* families[] = {
        L"EDGE_CHROMIUM", L"AVAST_SECURE_BROWSER", L"AVG_SECURE_BROWSER", L"OPERA_GX",
        L"THUNDERBIRD", L"CHROME", L"BRAVE", L"VIVALDI", L"OPERA", L"EDGE", L"MOZ",
        L"SAFARI", L"SPOTIFY", L"BANDICAM", L"CCLEANER"
    };
    for (const wchar_t* fam : families) {
        std::wstring prefix = std::wstring(L"N_") + fam + L"_";
        if (StartsWithI(key, prefix)) {
            std::wstring item = key.substr(prefix.size());
            if (std::wstring(fam) == L"MOZ" || std::wstring(fam) == L"THUNDERBIRD")
                return MozillaItem(fam, item, files, actions);
            if (std::wstring(fam) == L"SAFARI" || std::wstring(fam) == L"SPOTIFY" ||
                std::wstring(fam) == L"BANDICAM" || std::wstring(fam) == L"EDGE") {
                if (SystemItem(key, files, regKeys, actions)) return true;
                return false;
            }
            return ChromiumItem(fam, item, files, actions);
        }
    }
    return SystemItem(key, files, regKeys, actions);
}

bool ScanSpecialValidator(const std::wstring& key, std::vector<std::wstring>& paths) {
    std::vector<std::wstring> dirs;
    if (key == L"F_DESKTOP") {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &p))) {
            dirs.push_back(p);
            CoTaskMemFree(p);
        }
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_PublicDesktop, 0, nullptr, &p))) {
            dirs.push_back(p);
            CoTaskMemFree(p);
        }
    } else if (key == L"F_STARTMENU") {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Programs, 0, nullptr, &p))) {
            dirs.push_back(p);
            CoTaskMemFree(p);
        }
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_CommonPrograms, 0, nullptr, &p))) {
            dirs.push_back(p);
            CoTaskMemFree(p);
        }
    } else {
        return false;
    }
    std::vector<std::wstring> lnks;
    for (const auto& d : dirs) CollectLnk(d, lnks, 0);
    for (const auto& l : lnks) {
        if (ShortcutTargetMissing(l)) paths.push_back(l);
    }
    return true;
}

std::vector<SpecialAction> CollectSpecialActions(const std::vector<FileRule>& rules,
                                                 const std::vector<int>& categories) {
    std::vector<SpecialAction> out;
    std::set<std::wstring> seen;
    for (const auto& r : rules) {
        if (!categories.empty() &&
            std::find(categories.begin(), categories.end(), r.categoryId) == categories.end())
            continue;
        for (const auto& k : r.specialKeys) {
            std::vector<FileKeySpec> f;
            std::vector<std::wstring> regs;
            std::vector<SpecialAction> acts;
            if (!ExpandSpecialKey(k, f, regs, acts)) continue;
            for (const auto& a : acts) {
                std::wstring id = FormatUInt(static_cast<uint64_t>(a.type)) + L"|" + a.arg;
                if (seen.insert(id).second) out.push_back(a);
            }
        }
    }
    return out;
}

bool RunSpecialAction(const SpecialAction& action, std::wstring& err) {
    switch (action.type) {
    case SpecialActionType::ClearClipboard: {
        if (!OpenClipboard(nullptr)) { err = L"无法打开剪贴板"; return false; }
        EmptyClipboard();
        CloseClipboard();
        return true;
    }
    case SpecialActionType::FlushDns:
        if (!RunProcess(L"ipconfig.exe /flushdns")) { err = L"ipconfig /flushdns 失败"; return false; }
        return true;
    case SpecialActionType::EmptyRecycleBin: {
        HRESULT hr = SHEmptyRecycleBinW(nullptr, nullptr, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
        if (FAILED(hr) && hr != E_UNEXPECTED) { err = L"清空回收站失败"; return false; }
        return true;
    }
    case SpecialActionType::WipeFreeSpace: {
        wchar_t tmp[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmp);
        std::wstring file = std::wstring(tmp) + L"cm_wipe.tmp";
        HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) { err = L"无法创建擦除临时文件"; return false; }
        std::vector<char> buf(4 * 1024 * 1024, 0);
        DWORD written = 0;
        while (WriteFile(h, buf.data(), static_cast<DWORD>(buf.size()), &written, nullptr) && written > 0) {}
        CloseHandle(h);
        DeleteFileW(file.c_str());
        return true;
    }
    case SpecialActionType::CleanEnvironmentPath: {
        HKEY h{};
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ | KEY_WRITE, &h) != ERROR_SUCCESS) {
            err = L"无法打开 HKCU\\Environment";
            return false;
        }
        wchar_t buf[32767];
        DWORD size = sizeof(buf), type = 0;
        if (RegQueryValueExW(h, L"Path", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) != ERROR_SUCCESS) {
            RegCloseKey(h);
            return true;
        }
        std::vector<std::wstring> parts = Split(buf, L';');
        std::vector<std::wstring> keep;
        for (const auto& p : parts) {
            std::wstring t = Trim(p);
            if (t.empty()) continue;
            if (t.find(L'%') != std::wstring::npos) { keep.push_back(t); continue; }
            if (DirExists(ExpandEnv(t))) keep.push_back(t);
        }
        std::wstring joined;
        for (size_t i = 0; i < keep.size(); ++i) {
            if (i) joined += L";";
            joined += keep[i];
        }
        LONG rc = RegSetValueExW(h, L"Path", 0, type == REG_EXPAND_SZ ? REG_EXPAND_SZ : REG_SZ,
                                 reinterpret_cast<const BYTE*>(joined.c_str()),
                                 static_cast<DWORD>((joined.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(h);
        if (rc != ERROR_SUCCESS) { err = L"写入环境变量 Path 失败"; return false; }
        return true;
    }
    case SpecialActionType::ResetBrowserDownloadDir: {
        std::vector<std::wstring> prefs;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(JoinPath(action.arg, L"*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return true;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring p = JoinPath(JoinPath(action.arg, fd.cFileName), L"Preferences");
            if (FileExists(p)) prefs.push_back(p);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        for (const auto& p : prefs) {
            bool changed = false;
            ResetDownloadDirInPrefs(p, changed);
        }
        return true;
    }
    }
    err = L"未知动作";
    return false;
}

} // namespace cm
