#include "core/ini.h"
#include "core/text.h"

#include <windows.h>
#include <fstream>

namespace cm {

std::wstring IniSection::Get(const std::wstring& key) const {
    for (const auto& kv : keys)
        if (EqualsI(kv.name, key)) return kv.value;
    return std::wstring();
}

std::vector<std::pair<std::wstring, std::wstring>> IniSection::Numbered(const std::wstring& prefix) const {
    std::vector<std::pair<std::wstring, std::wstring>> out;
    for (int i = 1; i < 10000; ++i) {
        std::wstring k = prefix + FormatUInt(static_cast<uint64_t>(i));
        bool found = false;
        for (const auto& kv : keys) {
            if (EqualsI(kv.name, k)) {
                out.emplace_back(kv.name, kv.value);
                found = true;
                break;
            }
        }
        if (!found) break;
    }
    return out;
}

bool IniFile::LoadFromFile(const std::wstring& path) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return false;
    std::string bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return Parse(bytes);
}

bool IniFile::Parse(const std::string& bytes) {
    sections_.clear();
    std::wstring text;
    // UTF-16LE BOM
    if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xFF &&
        static_cast<unsigned char>(bytes[1]) == 0xFE) {
        size_t n = (bytes.size() - 2) / 2;
        text.resize(n);
        memcpy(&text[0], bytes.data() + 2, n * 2);
    } else {
        size_t off = 0;
        if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF &&
            static_cast<unsigned char>(bytes[1]) == 0xBB && static_cast<unsigned char>(bytes[2]) == 0xBF)
            off = 3;
        text = ToWide(bytes.substr(off), CP_ACP);
    }

    IniSection* cur = nullptr;
    size_t i = 0;
    while (i <= text.size()) {
        size_t j = text.find(L'\n', i);
        if (j == std::wstring::npos) j = text.size();
        std::wstring line = text.substr(i, j - i);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        i = j + 1;

        std::wstring s = Trim(line);
        if (s.empty() || s[0] == L';') {
            if (j == text.size()) break;
            continue;
        }
        if (s.front() == L'[' && s.back() == L']') {
            sections_.push_back(IniSection{});
            cur = &sections_.back();
            cur->name = Trim(s.substr(1, s.size() - 2));
        } else if (cur) {
            size_t eq = s.find(L'=');
            IniKey kv;
            if (eq == std::wstring::npos) {
                kv.name = s;
            } else {
                kv.name = Trim(s.substr(0, eq));
                kv.value = Trim(s.substr(eq + 1));
            }
            cur->keys.push_back(kv);
        }
        if (j == text.size()) break;
    }
    return true;
}

const IniSection* IniFile::Find(const std::wstring& name) const {
    for (const auto& s : sections_)
        if (EqualsI(s.name, name)) return &s;
    return nullptr;
}

} // namespace cm
