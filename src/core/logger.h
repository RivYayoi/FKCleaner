#pragma once
// 轻量日志：写入 %ProgramData%\FKCleaner\Logs\fkcleaner.log
#include <string>

namespace cm {

enum class LogLevel { Debug, Info, Warn, Error };

class Logger {
public:
    static Logger& Instance();
    bool Init(const std::wstring& logDir);
    void Write(LogLevel level, const std::wstring& msg);
    void Debug(const std::wstring& m) { Write(LogLevel::Debug, m); }
    void Info(const std::wstring& m) { Write(LogLevel::Info, m); }
    void Warn(const std::wstring& m) { Write(LogLevel::Warn, m); }
    void Error(const std::wstring& m) { Write(LogLevel::Error, m); }
    const std::wstring& Path() const { return path_; }

private:
    Logger() = default;
    std::wstring path_;
};

} // namespace cm
