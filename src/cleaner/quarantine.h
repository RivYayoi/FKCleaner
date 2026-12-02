#pragma once
// 隔离区：删除前落盘，manifest.json + manifest.tsv 记录原始路径/大小/哈希/时间
#include <string>
#include <vector>
#include <cstdint>

namespace cm {

struct QuarantineEntry {
    std::wstring kind;        // file / registry
    std::wstring original;    // 原始路径或注册表键
    std::wstring stored;      // 隔离区内相对路径
    uint64_t size = 0;
    std::wstring sha256;
    std::wstring timestamp;
};

class Quarantine {
public:
    Quarantine() = default;
    ~Quarantine();

    // 创建隔离区目录 %ProgramData%\FKCleaner\Quarantine\<guid>
    bool Begin(std::wstring& err);
    const std::wstring& Id() const { return id_; }
    const std::wstring& Root() const { return root_; }

    // 移动文件到隔离区并记录；失败返回 false
    bool StoreFile(const std::wstring& src, std::wstring& err);
    // 把一个已生成的 .reg 备份文件移入隔离区并记录
    bool StoreRegistryBackup(const std::wstring& regFile, const std::wstring& originalKey, std::wstring& err);

    bool Commit(std::wstring& err);
    const std::vector<QuarantineEntry>& Entries() const { return entries_; }

    // 静态恢复：读取指定 id 的 manifest.tsv 并还原
    static bool Restore(const std::wstring& id, std::wstring& err, int& restored, int& failed);

    static std::wstring BaseDir();

private:
    std::wstring id_;
    std::wstring root_;
    int fileIndex_ = 0;
    std::vector<QuarantineEntry> entries_;
};

std::wstring Sha256File(const std::wstring& path);
std::wstring NowStamp();

} // namespace cm
