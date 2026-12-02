// 自包含单元测试（Catch2 兼容风格的最小宏集合，离线可用）
#include "core/ini.h"
#include "core/path_util.h"
#include "core/rule_loader.h"
#include "core/text.h"
#include "registry/registry_scan.h"
#include "scan/special_handlers.h"
#include "backup/registry_backup.h"

#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>
#include <set>

static int g_pass = 0;
static int g_fail = 0;

#define REQUIRE(cond)                                                       \
    do {                                                                    \
        if (cond) { ++g_pass; }                                             \
        else { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } \
    } while (0)

#define TEST_CASE(fn) static void fn()

TEST_CASE(test_ini_parse) {
    cm::IniFile ini;
    const char* text =
        "; comment\r\n"
        "[Global]\r\nRevision=2089\r\n"
        "[Rule A]\r\n"
        "ID=1001\r\n"
        "LangSecRef=3002\r\n"
        "Default=True\r\n"
        "FileKey1=%TEMP%\\*|*.tmp|RECURSE\r\n"
        "FileKey2=C:\\X|*.log\r\n";
    REQUIRE(ini.Parse(text));
    REQUIRE(ini.Sections().size() == 2);
    const cm::IniSection* r = ini.Find(L"rule a");
    REQUIRE(r != nullptr);
    REQUIRE(r->Get(L"ID") == L"1001");
    REQUIRE(cm::EqualsI(r->Get(L"default"), L"True"));
    auto keys = r->Numbered(L"FileKey");
    REQUIRE(keys.size() == 2);
    REQUIRE(keys[0].second == L"%TEMP%\\*|*.tmp|RECURSE");
}

TEST_CASE(test_filekey_parse) {
    cm::FileKeySpec s = cm::ParseFileKeySpec(L"%TEMP%|*.tmp|RECURSE|REMOVESELF");
    REQUIRE(s.path == L"%TEMP%");
    REQUIRE(s.mask == L"*.tmp");
    REQUIRE(s.recurse);
    REQUIRE(s.removeSelf);
    cm::FileKeySpec d = cm::ParseFileKeySpec(L"C:\\Data\\*.log");
    REQUIRE(d.path == L"C:\\Data\\*.log");
    REQUIRE(d.mask == L"*");
    REQUIRE(!d.recurse);
}

TEST_CASE(test_env_expand) {
    std::wstring e = cm::ExpandEnv(L"%SystemRoot%\\Temp");
    REQUIRE(!e.empty());
    REQUIRE(e != L"%SystemRoot%\\Temp");
    REQUIRE(cm::DirExists(e));
}

TEST_CASE(test_wildcard) {
    REQUIRE(cm::WildcardMatch(L"C:\\Temp\\*.tmp", L"C:\\Temp\\a.tmp"));
    REQUIRE(!cm::WildcardMatch(L"C:\\Temp\\*.tmp", L"C:\\Temp\\a.log"));
    REQUIRE(cm::WildcardMatch(L"C:\\Temp\\*", L"C:\\Temp\\sub\\b.txt"));
}

TEST_CASE(test_exec_path) {
    REQUIRE(cm::ExtractExecutablePath(L"\"C:\\Program Files\\App\\a.exe\" /run") ==
            L"C:\\Program Files\\App\\a.exe");
    REQUIRE(cm::ExtractExecutablePath(L"C:\\App\\b.exe /quiet") == L"C:\\App\\b.exe");
    REQUIRE(cm::ExtractExecutablePath(L"") == L"");
}

TEST_CASE(test_rules_load) {
    cm::RuleSet rules;
    std::wstring err;
    bool ok = cm::LoadRules(cm::ToWide(CM_SOURCE_DIR) + L"\\rules", rules, err);
    REQUIRE(ok);
    REQUIRE(rules.fileRules.size() == 621);
    REQUIRE(rules.regRules.size() == 15);
    {
        std::set<std::wstring> ids;
        for (const auto& r : rules.fileRules) ids.insert(r.id);
        REQUIRE(ids.size() == rules.fileRules.size());
    }
    REQUIRE(!rules.protect.empty());
    int systemCount = 0, appCount = 0;
    for (const auto& r : rules.fileRules) {
        if (r.source == L"system") ++systemCount;
        else ++appCount;
    }
    REQUIRE(systemCount == 72);
    REQUIRE(appCount == 549);
}

TEST_CASE(test_registry_rule_ids) {
    cm::RuleSet rules;
    std::wstring err;
    REQUIRE(cm::LoadRules(cm::ToWide(CM_SOURCE_DIR) + L"\\rules", rules, err));
    bool hasSharedDlls = false;
    for (const auto& r : rules.regRules)
        if (r.validator == L"R_SHARED_DLLS") hasSharedDlls = true;
    REQUIRE(hasSharedDlls);
}

TEST_CASE(test_size_format) {
    REQUIRE(cm::FormatSize(0) == L"0.00 B");
    REQUIRE(cm::FormatSize(1024) == L"1.00 KB");
    REQUIRE(cm::FormatSize(1024ull * 1024 * 3 / 2) == L"1.50 MB");
}

TEST_CASE(test_split_join) {
    auto parts = cm::Split(L"a,b,,c", L',');
    REQUIRE(parts.size() == 4);
    REQUIRE(parts[2].empty());
    REQUIRE(cm::JoinPath(L"C:\\A", L"B\\C") == L"C:\\A\\B\\C");
    REQUIRE(cm::JoinPath(L"C:\\A\\", L"\\B") == L"C:\\A\\B");
}

TEST_CASE(test_downloads_guard) {
    REQUIRE(cm::IsDownloadsPath(L"C:\\Users\\Bob\\Downloads\\a.exe"));
    REQUIRE(cm::IsDownloadsPath(L"C:\\Users\\Bob\\Downloads\\sub\\b.zip"));
    REQUIRE(!cm::IsDownloadsPath(L"C:\\Users\\Bob\\Downloads2\\a.exe"));
    REQUIRE(!cm::IsDownloadsPath(L"C:\\Users\\Bob\\Documents\\Downloads\\a.exe"));
    REQUIRE(!cm::IsDownloadsPath(L"C:\\Users\\Bob\\AppData\\Local\\Temp\\a.tmp"));
}

TEST_CASE(test_all_special_keys_known) {
    cm::RuleSet rules;
    std::wstring err;
    REQUIRE(cm::LoadRules(cm::ToWide(CM_SOURCE_DIR) + L"\\rules", rules, err));
    int unknown = 0;
    for (const auto& r : rules.fileRules)
        for (const auto& k : r.specialKeys)
            if (!cm::IsKnownSpecialKey(k)) {
                ++unknown;
                std::printf("UNKNOWN SPECIAL KEY: %ls  (rule %ls)\n", k.c_str(), r.name.c_str());
            }
    REQUIRE(unknown == 0);
}

TEST_CASE(test_special_key_expansion) {
    std::vector<cm::FileKeySpec> files;
    std::vector<std::wstring> regs;
    std::vector<cm::SpecialAction> acts;
    REQUIRE(cm::ExpandSpecialKey(L"N_CHROME_CACHE", files, regs, acts));
    REQUIRE(!files.empty());
    REQUIRE(cm::ExpandSpecialKey(L"N_TEMP_DIRS", files, regs, acts));
    REQUIRE(!files.empty());
    files.clear();
    REQUIRE(cm::ExpandSpecialKey(L"N_MOZ_CACHE", files, regs, acts));
    REQUIRE(!files.empty());
    REQUIRE(!cm::ExpandSpecialKey(L"N_NOT_A_REAL_KEY", files, regs, acts));
}

TEST_CASE(test_registry_backup_scopes) {
    REQUIRE(cm::IsKnownRegistryScope(L"HKCU"));
    REQUIRE(cm::IsKnownRegistryScope(L"HKLM\\SOFTWARE"));
    REQUIRE(cm::IsKnownRegistryScope(L"HKLM\\SECURITY"));
    REQUIRE(!cm::IsKnownRegistryScope(L"HKLM\\NOPE"));
    REQUIRE(cm::DefaultBackupScopes().size() == 3);
}

int main() {
    test_ini_parse();
    test_filekey_parse();
    test_env_expand();
    test_wildcard();
    test_exec_path();
    test_rules_load();
    test_registry_rule_ids();
    test_size_format();
    test_split_join();
    test_downloads_guard();
    test_all_special_keys_known();
    test_special_key_expansion();
    test_registry_backup_scopes();
    std::printf("passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
