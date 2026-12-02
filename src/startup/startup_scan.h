#pragma once
// 启动项四条来源：Run/RunOnce 键、启动文件夹、计划任务、右键菜单扩展
#include <string>
#include <vector>
#include <functional>

namespace cm {

struct StartupEntry {
    std::wstring name;
    std::wstring command;
    std::wstring source;      // Run / RunOnce / Run32 / StartupFolder / ScheduledTask / ContextMenu
    std::wstring location;    // 注册表键、文件路径或任务路径
    std::wstring valueName;   // Run 值名 / StartupFolder 完整路径
    std::wstring hive;        // HKCU / HKLM / HKCR / System
    std::wstring targetPath;  // 解析后的目标文件
    std::wstring taskPath;    // 计划任务完整路径（含前导反斜杠）
    bool enabled = true;
    bool userScope = true;
    bool targetExists = false;
};

struct StartupScanResult {
    std::vector<StartupEntry> entries;
};

StartupScanResult ScanStartup(const std::function<void(const StartupEntry&)>& progress);

// 删除启动项（Run 值/快捷方式/计划任务/菜单扩展）；支持备份目录与隔离区
bool DeleteStartupEntry(const StartupEntry& e, const std::wstring& backupDir,
                        class Quarantine* quarantine, std::wstring& err);

// 启用/禁用：Run* 与 StartupFolder 走 StartupApproved，计划任务走 schtasks
bool SetStartupEnabled(const StartupEntry& e, bool enabled, std::wstring& err);

// 从命令字符串解析可执行文件路径（处理引号、环境变量、参数）
std::wstring ParseStartupTarget(const std::wstring& command);

// 打开启动项所在位置（资源管理器选中目标文件或注册表位置）
bool OpenStartupLocation(const StartupEntry& e, std::wstring& err);

} // namespace cm
