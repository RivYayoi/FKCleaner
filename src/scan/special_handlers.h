#pragma once
// SpecialKey (N_* / F_*) 内建处理器：把特殊键展开为文件规则、注册表项与自定义动作
#include "core/rule_model.h"

#include <string>
#include <vector>

namespace cm {

enum class SpecialActionType {
    ClearClipboard,
    FlushDns,
    EmptyRecycleBin,
    WipeFreeSpace,
    CleanEnvironmentPath,
    ResetBrowserDownloadDir
};

struct SpecialAction {
    SpecialActionType type;
    std::wstring arg;   // 浏览器 User Data 根路径
};

// 展开特殊键；返回 false 表示未知键
bool ExpandSpecialKey(const std::wstring& key,
                      std::vector<FileKeySpec>& files,
                      std::vector<std::wstring>& regKeys,
                      std::vector<SpecialAction>& actions);

// 校验型特殊键（损坏快捷方式）：返回具体文件路径
bool ScanSpecialValidator(const std::wstring& key, std::vector<std::wstring>& paths);

bool IsKnownSpecialKey(const std::wstring& key);

// 收集所选规则中包含的动作（同一动作只保留一次）
std::vector<SpecialAction> CollectSpecialActions(const std::vector<FileRule>& rules,
                                                 const std::vector<int>& categories);

// 执行一个动作；ok=false 时 err 给出原因
bool RunSpecialAction(const SpecialAction& action, std::wstring& err);

} // namespace cm
