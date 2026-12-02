#pragma once
// 路径工具：环境变量展开、通配匹配、存在性、文件大小、重解析点判定
#include <windows.h>
#include <string>
#include <cstdint>

namespace cm {

std::wstring ExpandEnv(const std::wstring& in);
bool FileExists(const std::wstring& path);
bool DirExists(const std::wstring& path);
bool IsReparsePoint(const std::wstring& path, DWORD attrs);
bool WildcardMatch(const std::wstring& pattern, const std::wstring& path);
std::wstring NormalizeSlashes(const std::wstring& in);
std::wstring GetFileNamePart(const std::wstring& path);
std::wstring GetDirectoryPart(const std::wstring& path);
uint64_t FileSizeBytes(const std::wstring& path);
bool IsAdminPath(const std::wstring& path);
// 是否位于下载目录（当前用户/公共/任意用户配置的 Downloads）
bool IsDownloadsPath(const std::wstring& path);

} // namespace cm
