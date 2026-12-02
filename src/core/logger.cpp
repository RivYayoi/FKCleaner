#include "core/logger.h"
#include "core/path_util.h"
#include "core/text.h"

#include <windows.h>
#include <shlobj.h>
#include <mutex>
#include <cstdio>

namespace cm {

namespace {
std::mutex g_mutex;

const wchar_t* LevelName(LogLevel l) {
    switch (l) {
    case LogLevel::Debug: return L"DEBUG";
    case LogLevel::Info: return L"INFO";
    case LogLevel::Warn: return L"WARN";
    case LogLevel::Error: return L"ERROR";
    }
    return L"INFO";
}
} // namespace

Logger& Logger::Instance() {
    static Logger inst;
    return inst;
}

bool Logger::Init(const std::wstring& logDir) {
    std::lock_guard<std::mutex> lock(g_mutex);
    std::wstring dir = logDir;
    if (dir.empty()) {
        wchar_t buf[MAX_PATH]{};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, buf)))
            dir = std::wstring(buf) + L"\\FKCleaner\\Logs";
        else
            dir = L".\\logs";
    }
    CreateDirectoryW(GetDirectoryPart(dir).c_str(), nullptr);
    CreateDirectoryW(dir.c_str(), nullptr);
    path_ = dir + L"\\cleanmaster.log";
    return true;
}

void Logger::Write(LogLevel level, const std::wstring& msg) {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (path_.empty()) {
        wchar_t buf[MAX_PATH]{};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, buf)))
            path_ = std::wstring(buf) + L"\\FKCleaner\\Logs\\fkcleaner.log";
        else
            path_ = L".\\cleanmaster.log";
    }
    FILE* f = _wfopen(path_.c_str(), L"a, ccs=UTF-8");
    if (!f) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fwprintf(f, L"%04u-%02u-%02u %02u:%02u:%02u [%s] %s\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             LevelName(level), msg.c_str());
    fclose(f);
}

} // namespace cm
