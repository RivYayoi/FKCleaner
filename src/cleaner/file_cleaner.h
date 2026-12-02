#pragma once
#include "scanner/file_scanner.h"
#include "cleaner/quarantine.h"

#include <string>
#include <vector>
#include <cstdint>

namespace cm {

struct CleanOptions {
    bool useQuarantine = true;
    bool recycleBin = false;
    bool delayIfLocked = true;
    bool dryRun = false;
};

struct CleanReport {
    int deleted = 0;
    int failed = 0;
    int scheduled = 0;
    uint64_t bytes = 0;
    bool aborted = false;
    std::vector<std::wstring> errors;
};

// 按扫描结果执行清理；隔离/备份失败立即中止
CleanReport CleanItems(const std::vector<ScanItem>& items, const CleanOptions& opt, Quarantine* quarantine);

} // namespace cm
