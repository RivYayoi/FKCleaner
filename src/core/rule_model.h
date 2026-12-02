#pragma once
// 规则模型：字段与 cc.exe 内嵌 INI 键一一对应
#include <string>
#include <vector>
#include <cstdint>

namespace cm {

// FileKeyN = path|mask|FLAG...
struct FileKeySpec {
    std::wstring path;
    std::wstring mask;
    bool recurse = false;
    bool removeSelf = false;
    std::vector<std::wstring> flags;
    std::wstring raw;
};

// ExcludeKeyN 同格式
using ExcludeKeySpec = FileKeySpec;

struct FileRule {
    std::wstring id;            // win.<ID> / app.<ID>
    int categoryId = 0;         // LangSecRef
    std::wstring group;         // 分类组名
    std::wstring name;          // 节名
    int binaryId = 0;           // ID=
    int langRef = 0;            // LangRef=
    std::wstring source;        // system / apps
    std::wstring rva;           // 资源内偏移
    std::vector<FileKeySpec> includes;
    std::vector<ExcludeKeySpec> excludes;
    std::vector<std::wstring> registryKeys;
    std::vector<std::wstring> specialKeys;
    std::vector<std::wstring> detect;
    std::vector<std::wstring> detectFiles;
    std::vector<std::wstring> detectOs;
    std::vector<std::wstring> specialDetect;
    std::vector<std::wstring> warnings;
    bool defaultChecked = false;
    bool requiresAdmin = false;
    std::wstring risk = L"low";
};

struct RegRule {
    std::wstring id;            // reg.<validator>
    int categoryId = 0;
    std::wstring group;
    std::wstring name;
    int binaryId = 0;
    int langRef = 0;
    std::wstring rva;
    std::wstring validator;     // SpecialKey1，例如 R_SHARED_DLLS
    bool defaultChecked = true;
    std::wstring risk = L"medium";
    bool requiresAdmin = true;
};

struct ProtectEntry {
    std::wstring pattern;
    std::wstring scope;
    std::wstring rule;
    std::wstring source;        // exclude-rule / system-critical
};

struct RuleSet {
    int systemRevision = 0;
    int registryRevision = 0;
    std::vector<FileRule> fileRules;
    std::vector<RegRule> regRules;
    std::vector<ProtectEntry> protect;
};

} // namespace cm
