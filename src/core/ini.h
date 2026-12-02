#pragma once
// 与 CCleaner 内嵌规则同格式的 INI 解析器
#include <string>
#include <vector>

namespace cm {

struct IniKey {
    std::wstring name;
    std::wstring value;
};

struct IniSection {
    std::wstring name;
    std::vector<IniKey> keys;

    // 大小写不敏感取第一个值；不存在返回空
    std::wstring Get(const std::wstring& key) const;
    // 按 "FileKey1..N" 顺序收集
    std::vector<std::pair<std::wstring, std::wstring>> Numbered(const std::wstring& prefix) const;
};

class IniFile {
public:
    bool LoadFromFile(const std::wstring& path);
    bool Parse(const std::string& bytes);
    const std::vector<IniSection>& Sections() const { return sections_; }
    const IniSection* Find(const std::wstring& name) const;

private:
    std::vector<IniSection> sections_;
};

} // namespace cm
