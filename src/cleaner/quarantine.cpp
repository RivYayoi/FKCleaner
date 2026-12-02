#include "cleaner/quarantine.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <objbase.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <fstream>
#include <sstream>

#pragma comment(lib, "bcrypt.lib")

namespace cm {

namespace {

std::wstring NewGuid() {
    GUID g{};
    CoCreateGuid(&g);
    wchar_t buf[64];
    swprintf_s(buf, L"%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
               g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
               g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return buf;
}

bool EnsureDir(const std::wstring& dir) {
    if (DirExists(dir)) return true;
    // 逐级创建
    std::wstring cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == L'\\' || i + 1 == dir.size()) {
            if (cur.size() > 3) CreateDirectoryW(cur.c_str(), nullptr);
        }
    }
    return DirExists(dir);
}

std::wstring JsonEscape(const std::wstring& s) {
    std::wstring o;
    for (wchar_t c : s) {
        switch (c) {
        case L'\\': o += L"\\\\"; break;
        case L'"': o += L"\\\""; break;
        case L'\n': o += L"\\n"; break;
        case L'\r': o += L"\\r"; break;
        case L'\t': o += L"\\t"; break;
        default: o.push_back(c);
        }
    }
    return o;
}

bool MoveFileTo(const std::wstring& src, const std::wstring& dst, std::wstring& err) {
    if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING))
        return true;
    DWORD e = GetLastError();
    wchar_t buf[256];
    swprintf_s(buf, L"MoveFileEx 失败 (%lu): %s -> %s", e, src.c_str(), dst.c_str());
    err = buf;
    return false;
}

} // namespace

Quarantine::~Quarantine() = default;

std::wstring Quarantine::BaseDir() {
    wchar_t buf[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, buf)))
        return std::wstring(buf) + L"\\FKCleaner\\Quarantine";
    return L".\\Quarantine";
}

bool Quarantine::Begin(std::wstring& err) {
    id_ = NewGuid();
    root_ = JoinPath(BaseDir(), id_);
    if (!EnsureDir(JoinPath(root_, L"files"))) {
        err = L"无法创建隔离区目录: " + root_;
        return false;
    }
    Logger::Instance().Info(L"隔离区创建: " + root_);
    return true;
}

std::wstring Sha256File(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::wstring();
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::wstring result;
    DWORD objSize = 0, cb = 0, hashSize = 0;
    std::vector<unsigned char> obj, digest;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize),
                          sizeof(objSize), &cb, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize),
                          sizeof(hashSize), &cb, 0) == 0) {
        obj.resize(objSize);
        digest.resize(hashSize);
        if (BCryptCreateHash(alg, &hash, obj.data(), objSize, nullptr, 0, 0) == 0) {
            std::vector<unsigned char> buf(1 << 16);
            DWORD read = 0;
            bool ok = true;
            while (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read > 0) {
                if (BCryptHashData(hash, buf.data(), read, 0) != 0) { ok = false; break; }
            }
            if (ok && BCryptFinishHash(hash, digest.data(), hashSize, 0) == 0) {
                wchar_t hex[3];
                for (unsigned char b : digest) {
                    swprintf_s(hex, L"%02x", b);
                    result += hex;
                }
            }
            BCryptDestroyHash(hash);
        }
    }
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    return result;
}

std::wstring NowStamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf_s(buf, L"%04u%02u%02u-%02u%02u%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool Quarantine::StoreFile(const std::wstring& src, std::wstring& err) {
    QuarantineEntry e;
    e.kind = L"file";
    e.original = src;
    e.size = FileSizeBytes(src);
    e.sha256 = Sha256File(src);
    e.timestamp = NowStamp();
    wchar_t name[512];
    swprintf_s(name, L"%05d_%s", fileIndex_++, GetFileNamePart(src).c_str());
    std::wstring rel = std::wstring(L"files\\") + name;
    e.stored = rel;
    std::wstring dst = JoinPath(root_, rel);
    if (!MoveFileTo(src, dst, err)) return false;
    entries_.push_back(e);
    return true;
}

bool Quarantine::StoreRegistryBackup(const std::wstring& regFile, const std::wstring& originalKey, std::wstring& err) {
    QuarantineEntry e;
    e.kind = L"registry";
    e.original = originalKey;
    e.size = FileSizeBytes(regFile);
    e.sha256 = Sha256File(regFile);
    e.timestamp = NowStamp();
    wchar_t name[512];
    swprintf_s(name, L"%05d_%s.reg", fileIndex_++, NowStamp().c_str());
    std::wstring rel = std::wstring(L"files\\") + name;
    e.stored = rel;
    std::wstring dst = JoinPath(root_, rel);
    if (!MoveFileTo(regFile, dst, err)) return false;
    entries_.push_back(e);
    return true;
}

bool Quarantine::Commit(std::wstring& err) {
    if (root_.empty()) { err = L"隔离区未初始化"; return false; }
    // manifest.json
    std::wstring jp = JoinPath(root_, L"manifest.json");
    FILE* jf = _wfopen(jp.c_str(), L"wb");
    if (!jf) { err = L"无法写入 manifest.json"; return false; }
    std::string js = "{\n";
    js += "  \"id\": \"" + ToUtf8(id_) + "\",\n";
    js += "  \"created\": \"" + ToUtf8(NowStamp()) + "\",\n";
    js += "  \"entries\": [\n";
    for (size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        js += "    {\"kind\":\"" + ToUtf8(e.kind) + "\",\"original\":\"" + ToUtf8(JsonEscape(e.original)) +
              "\",\"stored\":\"" + ToUtf8(JsonEscape(e.stored)) + "\",\"size\":" + std::to_string(e.size) +
              ",\"sha256\":\"" + ToUtf8(e.sha256) + "\",\"time\":\"" + ToUtf8(e.timestamp) + "\"}";
        if (i + 1 < entries_.size()) js += ",";
        js += "\n";
    }
    js += "  ]\n}\n";
    fwrite(js.data(), 1, js.size(), jf);
    fclose(jf);

    // manifest.tsv（恢复用）
    std::wstring tp = JoinPath(root_, L"manifest.tsv");
    FILE* tf = _wfopen(tp.c_str(), L"wb, ccs=UTF-8");
    if (!tf) { err = L"无法写入 manifest.tsv"; return false; }
    for (const auto& e : entries_) {
        fwprintf(tf, L"%s\t%s\t%s\t%llu\t%s\t%s\n", e.kind.c_str(), e.original.c_str(), e.stored.c_str(),
                 static_cast<unsigned long long>(e.size), e.sha256.c_str(), e.timestamp.c_str());
    }
    fclose(tf);
    Logger::Instance().Info(L"隔离区提交: " + root_ + L" 条目=" + FormatUInt(entries_.size()));
    return true;
}

bool Quarantine::Restore(const std::wstring& id, std::wstring& err, int& restored, int& failed) {
    restored = failed = 0;
    std::wstring root = JoinPath(BaseDir(), id);
    std::wstring tp = JoinPath(root, L"manifest.tsv");
    FILE* tf = _wfopen(tp.c_str(), L"rb, ccs=UTF-8");
    if (!tf) { err = L"未找到隔离清单: " + tp; return false; }
    wchar_t line[8192];
    while (fgetws(line, 8192, tf)) {
        std::wstring s = line;
        while (!s.empty() && (s.back() == L'\n' || s.back() == L'\r')) s.pop_back();
        if (s.empty()) continue;
        std::vector<std::wstring> f = Split(s, L'\t');
        if (f.size() < 5) continue;
        const std::wstring& kind = f[0];
        const std::wstring& original = f[1];
        const std::wstring& stored = f[2];
        std::wstring src = JoinPath(root, stored);
        if (kind == L"registry") {
            // 通过 reg.exe import 还原
            std::wstring cmd = L"reg.exe import \"" + src + L"\"";
            STARTUPINFOW si{ sizeof(si) };
            PROCESS_INFORMATION pi{};
            std::wstring mut = cmd;
            if (CreateProcessW(nullptr, &mut[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 30000);
                DWORD code = 1;
                GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                if (code == 0) ++restored; else ++failed;
            } else ++failed;
            continue;
        }
        std::wstring dir = GetDirectoryPart(original);
        if (!dir.empty()) EnsureDir(dir);
        if (FileExists(src) && !FileExists(original)) {
            if (MoveFileExW(src.c_str(), original.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING))
                ++restored;
            else
                ++failed;
        } else {
            ++failed;
        }
    }
    fclose(tf);
    return failed == 0;
}

} // namespace cm
