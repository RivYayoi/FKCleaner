#pragma once
// 文件扫描：路径展开、通配匹配、排除判断、递归、重解析点跳过
#include "core/rule_model.h"

#include <string>
#include <vector>
#include <functional>
#include <cstdint>

namespace cm {

struct ScanItem {
    std::wstring ruleId;
    std::wstring ruleName;
    std::wstring group;
    int categoryId = 0;
    std::wstring path;
    uint64_t size = 0;
    bool isDir = false;
};

struct CategoryStat {
    int categoryId = 0;
    std::wstring group;
    int ruleCount = 0;
    int itemCount = 0;
    uint64_t bytes = 0;
};

struct ScanResult {
    std::vector<ScanItem> items;
    std::vector<CategoryStat> categories;
    uint64_t totalBytes = 0;
    int failedDirs = 0;
};

class FileScanner {
public:
    explicit FileScanner(const RuleSet& rules, bool skipDownloads = true)
        : rules_(rules), skipDownloads_(skipDownloads) {}

    // categories 为空表示全部分类；progress 每产出一项回调一次
    ScanResult Scan(const std::vector<int>& categories,
                    const std::function<void(const ScanItem&)>& progress,
                    bool includeNonDefault = true) const;

    bool RuleAvailable(const FileRule& r) const;

private:
    void ScanRule(const FileRule& r, ScanResult& out,
                  const std::function<void(const ScanItem&)>& progress) const;
    void EnumerateDir(const FileRule& r, const FileKeySpec& spec, const std::wstring& dir,
                      int depth, ScanResult& out,
                      const std::function<void(const ScanItem&)>& progress) const;
    bool IsExcluded(const FileRule& r, const std::wstring& fullPath, bool isDir) const;
    bool IsProtected(const FileRule& r, const std::wstring& fullPath) const;

    const RuleSet& rules_;
    bool skipDownloads_ = true;
};

// 展开含通配符的目录路径（逐段 FindFirstFile）
std::vector<std::wstring> ExpandDirPattern(const std::wstring& pattern);

} // namespace cm
