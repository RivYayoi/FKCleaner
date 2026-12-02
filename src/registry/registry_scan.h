#pragma once
// 注册表扫描：15 个 validator 逐条实现
#include "core/rule_model.h"

#include <string>
#include <vector>
#include <functional>

namespace cm {

enum class RegFixKind {
    DeleteValue,
    DeleteKey,
    DeleteKeyTree
};

struct RegIssue {
    std::wstring ruleId;
    std::wstring ruleName;
    std::wstring group;
    int categoryId = 0;
    std::wstring hive;          // HKLM / HKCU / HKCR
    std::wstring keyPath;       // 相对 hive
    std::wstring valueName;     // 空表示键本身
    std::wstring description;
    RegFixKind fix = RegFixKind::DeleteValue;
    bool is64 = true;
};

struct RegScanResult {
    std::vector<RegIssue> issues;
    int scannedKeys = 0;
};

class RegistryScanner {
public:
    explicit RegistryScanner(const RuleSet& rules) : rules_(rules) {}
    RegScanResult Scan(const std::vector<int>& categories,
                       const std::function<void(const RegIssue&)>& progress) const;

private:
    void RunValidator(const RegRule& r, RegScanResult& out,
                      const std::function<void(const RegIssue&)>& progress) const;
    const RuleSet& rules_;
};

// 命令/null 分隔字符串里提取可执行文件路径
std::wstring ExtractExecutablePath(const std::wstring& command);
std::wstring ExpandRegStrings(const std::wstring& in);

} // namespace cm
