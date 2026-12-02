#pragma once
#include "core/rule_model.h"
#include <string>

namespace cm {

// 从 rules 目录加载 system.ini / apps.ini / registry.ini
bool LoadRules(const std::wstring& rulesDir, RuleSet& out, std::wstring& err);

// 解析 "path|mask|FLAG" 形式的 FileKey
FileKeySpec ParseFileKeySpec(const std::wstring& raw);

} // namespace cm
