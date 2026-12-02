#pragma once
#include "registry/registry_scan.h"
#include "cleaner/quarantine.h"

#include <string>
#include <vector>

namespace cm {

struct FixReport {
    int fixed = 0;
    int failed = 0;
    bool aborted = false;
    std::vector<std::wstring> errors;
};

// 递归导出注册表键到 .reg 文本（Windows Registry Editor Version 5.00）
bool ExportKeyToRegFile(const std::wstring& hive, const std::wstring& keyPath,
                        const std::wstring& outFile, bool is64, std::wstring& err);

// 修复注册表问题；每个问题修复前导出备份。备份失败则中止（aborted=true）
FixReport FixRegistryIssues(const std::vector<RegIssue>& issues, const std::wstring& backupDir,
                            Quarantine* quarantine);

// 删除文件清理规则里的 RegKey 项（同样先备份）
bool CleanRuleRegistryKey(const std::wstring& keySpec, const std::wstring& backupDir,
                          Quarantine* quarantine, std::wstring& err);

// 在 regedit 中定位到指定键（复制完整路径并发送 Ctrl+L / Ctrl+V / Enter）
bool OpenRegistryKey(const std::wstring& hive, const std::wstring& keyPath, std::wstring& err);

} // namespace cm
