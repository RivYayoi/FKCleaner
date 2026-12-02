#include "cleaner/file_cleaner.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <shellapi.h>

namespace cm {

namespace {

bool RecycleOne(const std::wstring& path) {
    std::vector<wchar_t> buf(path.size() + 2, 0);
    memcpy(buf.data(), path.c_str(), (path.size() + 1) * sizeof(wchar_t));
    SHFILEOPSTRUCTW op{};
    op.wFunc = FO_DELETE;
    op.pFrom = buf.data();
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
    return SHFileOperationW(&op) == 0 && !op.fAnyOperationsAborted;
}

bool ScheduleDelete(const std::wstring& path) {
    return MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT) != FALSE;
}

} // namespace

CleanReport CleanItems(const std::vector<ScanItem>& items, const CleanOptions& opt, Quarantine* quarantine) {
    CleanReport rep;
    for (const auto& it : items) {
        if (opt.dryRun) {
            ++rep.deleted;
            rep.bytes += it.size;
            continue;
        }
        if (it.isDir) {
            if (RemoveDirectoryW(it.path.c_str())) {
                ++rep.deleted;
            } else if (GetLastError() != ERROR_DIR_NOT_EMPTY) {
                ++rep.failed;
                rep.errors.push_back(L"删除目录失败: " + it.path);
            }
            continue;
        }

        if (opt.useQuarantine && quarantine) {
            std::wstring err;
            if (!quarantine->StoreFile(it.path, err)) {
                rep.aborted = true;
                rep.errors.push_back(L"隔离失败，已中止: " + err);
                Logger::Instance().Error(L"隔离失败，中止清理: " + err);
                return rep;
            }
            ++rep.deleted;
            rep.bytes += it.size;
            continue;
        }

        bool ok = false;
        if (opt.recycleBin) ok = RecycleOne(it.path);
        else ok = DeleteFileW(it.path.c_str()) != FALSE;
        if (ok) {
            ++rep.deleted;
            rep.bytes += it.size;
            continue;
        }
        DWORD e = GetLastError();
        if (opt.delayIfLocked && (e == ERROR_SHARING_VIOLATION || e == ERROR_ACCESS_DENIED ||
                                  e == ERROR_LOCK_VIOLATION)) {
            if (ScheduleDelete(it.path)) {
                ++rep.scheduled;
                rep.bytes += it.size;
                Logger::Instance().Info(L"已登记重启删除: " + it.path);
                continue;
            }
        }
        ++rep.failed;
        wchar_t buf[512];
        swprintf_s(buf, L"删除失败 (%lu): %s", e, it.path.c_str());
        rep.errors.push_back(buf);
    }
    return rep;
}

} // namespace cm
