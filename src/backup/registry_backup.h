#pragma once
// 注册表整键备份/还原（RegSaveKeyEx / RegRestoreKey）
#include <string>
#include <vector>

namespace cm {

struct RegistryBackupEntry {
    std::wstring scope;    // HKCU / HKLM\SOFTWARE / HKLM\SYSTEM / HKLM\SAM / HKLM\SECURITY
    std::wstring file;     // 完整路径
    unsigned long long bytes = 0;
    std::wstring sha256;
};

struct RegistryBackupResult {
    bool ok = false;
    bool needAdmin = false;
    std::wstring dir;
    std::vector<RegistryBackupEntry> entries;
    std::vector<std::wstring> errors;
};

// 备份到 baseDir\<时间戳>\，每个 scope 一个 .hiv + manifest.json
RegistryBackupResult CreateRegistryBackup(const std::wstring& baseDir,
                                          const std::vector<std::wstring>& scopes);

// 还原单个 .hiv/.reg；scope 指明目标键（HKCU / HKLM\SOFTWARE / ...）
bool RestoreRegistryBackup(const std::wstring& hiveFile, const std::wstring& scope,
                           std::wstring& err);

struct RegistryRestoreResult {
    int restored = 0;
    int failed = 0;
    std::vector<std::wstring> errors;
};

// 还原整个快照目录：按文件名推断范围（HKCU.reg / HKLM_SOFTWARE.hiv ...）
RegistryRestoreResult RestoreRegistrySnapshot(const std::wstring& dir);

// all = HKCU + HKLM\SOFTWARE + HKLM\SYSTEM
std::vector<std::wstring> DefaultBackupScopes();

bool IsKnownRegistryScope(const std::wstring& scope);

} // namespace cm
