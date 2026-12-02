#include "registry/registry_fix.h"
#include "core/path_util.h"
#include "core/text.h"
#include "core/logger.h"

#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <vector>
#include <cstdio>

namespace cm {

namespace {

struct HiveRoot {
    const wchar_t* name;
    HKEY key;
};

HiveRoot Resolve(const std::wstring& hive) {
    if (EqualsI(hive, L"HKLM")) return { L"HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE };
    if (EqualsI(hive, L"HKCU")) return { L"HKEY_CURRENT_USER", HKEY_CURRENT_USER };
    if (EqualsI(hive, L"HKCR")) return { L"HKEY_CLASSES_ROOT", HKEY_CLASSES_ROOT };
    if (EqualsI(hive, L"HKU")) return { L"HKEY_USERS", HKEY_USERS };
    return { L"", nullptr };
}

std::wstring EscapeRegString(const std::wstring& s) {
    std::wstring o;
    for (wchar_t c : s) {
        if (c == L'\\') o += L"\\\\";
        else if (c == L'"') o += L"\\\"";
        else o.push_back(c);
    }
    return o;
}

std::wstring HexBytes(const std::vector<unsigned char>& b) {
    std::wstring out;
    wchar_t buf[8];
    for (size_t i = 0; i < b.size(); ++i) {
        swprintf_s(buf, L"%02x", b[i]);
        out += buf;
        if (i + 1 < b.size()) out += L",";
    }
    return out;
}

bool WriteValues(FILE* f, HKEY h) {
    wchar_t name[1024];
    for (DWORD i = 0;; ++i) {
        DWORD len = 1024, type = 0, size = 0;
        LONG rc = RegEnumValueW(h, i, name, &len, nullptr, &type, nullptr, &size);
        if (rc != ERROR_SUCCESS) break;
        std::vector<unsigned char> data(size + 8);
        DWORD sz = static_cast<DWORD>(data.size());
        if (RegQueryValueExW(h, name, nullptr, &type, data.data(), &sz) != ERROR_SUCCESS) continue;
        data.resize(sz);
        std::wstring vname(name, len);
        std::wstring prefix = vname.empty() ? L"@" : L"\"" + EscapeRegString(vname) + L"\"";
        switch (type) {
        case REG_SZ: {
            std::wstring v(reinterpret_cast<const wchar_t*>(data.data()), sz / sizeof(wchar_t));
            while (!v.empty() && v.back() == L'\0') v.pop_back();
            fwprintf(f, L"%s=\"%s\"\r\n", prefix.c_str(), EscapeRegString(v).c_str());
            break;
        }
        case REG_EXPAND_SZ: {
            std::wstring v(reinterpret_cast<const wchar_t*>(data.data()), sz / sizeof(wchar_t));
            if (v.empty() || v.back() != L'\0') v.push_back(L'\0');
            std::vector<unsigned char> raw(v.size() * sizeof(wchar_t));
            memcpy(raw.data(), v.data(), raw.size());
            fwprintf(f, L"%s=hex(2):%s\r\n", prefix.c_str(), HexBytes(raw).c_str());
            break;
        }
        case REG_DWORD: {
            DWORD d = data.size() >= 4 ? *reinterpret_cast<DWORD*>(data.data()) : 0;
            fwprintf(f, L"%s=dword:%08x\r\n", prefix.c_str(), d);
            break;
        }
        case REG_QWORD: {
            ULONGLONG q = 0;
            if (data.size() >= 8) memcpy(&q, data.data(), 8);
            std::vector<unsigned char> raw(8);
            memcpy(raw.data(), &q, 8);
            fwprintf(f, L"%s=hex(b):%s\r\n", prefix.c_str(), HexBytes(raw).c_str());
            break;
        }
        case REG_MULTI_SZ: {
            fwprintf(f, L"%s=hex(7):%s\r\n", prefix.c_str(), HexBytes(data).c_str());
            break;
        }
        default: {
            fwprintf(f, L"%s=hex:%s\r\n", prefix.c_str(), HexBytes(data).c_str());
            break;
        }
        }
    }
    return true;
}

bool ExportRecursive(FILE* f, HKEY root, const std::wstring& fullPath, const std::wstring& relPath,
                     REGSAM extra, std::wstring& err) {
    HKEY h{};
    if (RegOpenKeyExW(root, fullPath.c_str(), 0, KEY_READ | extra, &h) != ERROR_SUCCESS) {
        err = L"无法打开注册表键: " + fullPath;
        return false;
    }
    fwprintf(f, L"[%s]\r\n", relPath.c_str());
    WriteValues(f, h);
    fwprintf(f, L"\r\n");

    std::vector<std::wstring> subs;
    wchar_t name[1024];
    for (DWORD i = 0;; ++i) {
        DWORD len = 1024;
        if (RegEnumKeyExW(h, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        subs.push_back(std::wstring(name, len));
    }
    RegCloseKey(h);
    for (const auto& s : subs) {
        std::wstring childFull = fullPath + L"\\" + s;
        std::wstring childRel = relPath + L"\\" + s;
        if (!ExportRecursive(f, root, childFull, childRel, extra, err)) return false;
    }
    return true;
}

} // namespace

bool ExportKeyToRegFile(const std::wstring& hive, const std::wstring& keyPath,
                        const std::wstring& outFile, bool is64, std::wstring& err) {
    HiveRoot hr = Resolve(hive);
    if (!hr.key) { err = L"未知 hive: " + hive; return false; }
    REGSAM extra = is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY;
    FILE* f = _wfopen(outFile.c_str(), L"wb, ccs=UTF-16LE");
    if (!f) { err = L"无法创建备份文件: " + outFile; return false; }
    fwprintf(f, L"Windows Registry Editor Version 5.00\r\n\r\n");
    std::wstring rel = hr.name + std::wstring(L"\\") + keyPath;
    bool ok = ExportRecursive(f, hr.key, keyPath, rel, extra, err);
    fclose(f);
    return ok;
}

static bool DeleteIssueKey(const RegIssue& i, std::wstring& err) {
    HiveRoot hr = Resolve(i.hive);
    if (!hr.key) { err = L"未知 hive"; return false; }
    REGSAM extra = i.is64 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY;
    if (i.fix == RegFixKind::DeleteValue) {
        HKEY h{};
        if (RegOpenKeyExW(hr.key, i.keyPath.c_str(), 0, KEY_SET_VALUE | extra, &h) != ERROR_SUCCESS) {
            err = L"无法打开键写值: " + i.keyPath;
            return false;
        }
        LONG rc = RegDeleteValueW(h, i.valueName.c_str());
        RegCloseKey(h);
        if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) { err = L"删除值失败"; return false; }
        return true;
    }
    if (i.fix == RegFixKind::DeleteKeyTree) {
        LONG rc = RegDeleteTreeW(hr.key, i.keyPath.c_str());
        if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) { err = L"删除键树失败"; return false; }
        return true;
    }
    HKEY parent{};
    std::wstring parentPath = GetDirectoryPart(i.keyPath);
    std::wstring leaf = GetFileNamePart(i.keyPath);
    if (parentPath.empty()) { err = L"无法定位父键"; return false; }
    if (RegOpenKeyExW(hr.key, parentPath.c_str(), 0, KEY_WRITE | extra, &parent) != ERROR_SUCCESS) {
        err = L"无法打开父键: " + parentPath;
        return false;
    }
    LONG rc = RegDeleteKeyExW(parent, leaf.c_str(), extra, 0);
    RegCloseKey(parent);
    if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) { err = L"删除键失败"; return false; }
    return true;
}

FixReport FixRegistryIssues(const std::vector<RegIssue>& issues, const std::wstring& backupDir,
                            Quarantine* quarantine) {
    FixReport rep;
    if (!backupDir.empty()) SHCreateDirectoryExW(nullptr, backupDir.c_str(), nullptr);
    for (const auto& i : issues) {
        std::wstring stamp = NowStamp();
        wchar_t fn[512];
        swprintf_s(fn, L"%s\\reg_%s_%s.reg", backupDir.c_str(), i.hive.c_str(), stamp.c_str());
        std::wstring err;
        if (!ExportKeyToRegFile(i.hive, i.keyPath, fn, i.is64, err)) {
            rep.aborted = true;
            rep.errors.push_back(L"备份失败，已中止: " + err);
            Logger::Instance().Error(L"注册表备份失败，中止: " + err);
            return rep;
        }
        if (quarantine) {
            if (!quarantine->StoreRegistryBackup(fn, i.hive + L"\\" + i.keyPath, err)) {
                rep.aborted = true;
                rep.errors.push_back(L"隔离失败，已中止: " + err);
                return rep;
            }
        }
        if (DeleteIssueKey(i, err)) {
            ++rep.fixed;
        } else {
            ++rep.failed;
            rep.errors.push_back(i.keyPath + L": " + err);
        }
    }
    return rep;
}

bool CleanRuleRegistryKey(const std::wstring& keySpec, const std::wstring& backupDir,
                          Quarantine* quarantine, std::wstring& err) {    std::vector<std::wstring> parts = Split(keySpec, L'|');
    std::wstring full = Trim(parts[0]);
    std::wstring value = parts.size() > 1 ? Trim(parts[1]) : L"";
    std::vector<std::wstring> hp = Split(full, L'\\');
    if (hp.size() < 2) { err = L"非法注册表路径: " + keySpec; return false; }
    std::wstring hive = hp[0];
    std::wstring keyPath;
    for (size_t i = 1; i < hp.size(); ++i) {
        if (i > 1) keyPath += L"\\";
        keyPath += hp[i];
    }
    RegIssue issue;
    issue.hive = hive;
    issue.keyPath = keyPath;
    issue.valueName = value;
    issue.fix = value.empty() ? RegFixKind::DeleteKeyTree : RegFixKind::DeleteValue;
    issue.is64 = true;
    FixReport r = FixRegistryIssues({ issue }, backupDir, quarantine);
    if (r.aborted) { err = L"备份失败"; return false; }
    if (r.failed) { err = L"删除失败"; return false; }
    return true;
}

namespace {

std::wstring FullHiveName(const std::wstring& hive) {
    if (EqualsI(hive, L"HKCU")) return L"HKEY_CURRENT_USER";
    if (EqualsI(hive, L"HKLM")) return L"HKEY_LOCAL_MACHINE";
    if (EqualsI(hive, L"HKCR")) return L"HKEY_CLASSES_ROOT";
    if (EqualsI(hive, L"HKU")) return L"HKEY_USERS";
    return hive;
}

bool CopyTextToClipboard(const std::wstring& text) {
    if (!OpenClipboard(nullptr)) return false;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    bool ok = false;
    if (mem) {
        void* p = GlobalLock(mem);
        if (p) {
            memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            ok = SetClipboardData(CF_UNICODETEXT, mem) != nullptr;
        }
        if (!ok) GlobalFree(mem);
    }
    CloseClipboard();
    return ok;
}

void SendKey(WORD vk, bool withCtrl) {
    INPUT in[4]{};
    int n = 0;
    if (withCtrl) {
        in[n].type = INPUT_KEYBOARD;
        in[n].ki.wVk = VK_CONTROL;
        ++n;
    }
    in[n].type = INPUT_KEYBOARD;
    in[n].ki.wVk = vk;
    ++n;
    in[n].type = INPUT_KEYBOARD;
    in[n].ki.wVk = vk;
    in[n].ki.dwFlags = KEYEVENTF_KEYUP;
    ++n;
    if (withCtrl) {
        in[n].type = INPUT_KEYBOARD;
        in[n].ki.wVk = VK_CONTROL;
        in[n].ki.dwFlags = KEYEVENTF_KEYUP;
        ++n;
    }
    SendInput(static_cast<UINT>(n), in, sizeof(INPUT));
}

} // namespace

bool OpenRegistryKey(const std::wstring& hive, const std::wstring& keyPath, std::wstring& err) {
    std::wstring full = FullHiveName(hive) + L"\\" + keyPath;
    if (!CopyTextToClipboard(full)) { err = L"无法写入剪贴板"; return false; }
    HINSTANCE r = ShellExecuteW(nullptr, L"open", L"regedit.exe", nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) <= 32) { err = L"无法启动 regedit"; return false; }

    HWND reg = nullptr;
    for (int i = 0; i < 40 && !reg; ++i) {
        Sleep(100);
        reg = FindWindowW(L"RegEdit_RegEdit", nullptr);
    }
    if (reg) {
        SetForegroundWindow(reg);
        Sleep(250);
        if (GetForegroundWindow() == reg) {
            SendKey(L'L', true);   // 地址栏
            Sleep(120);
            SendKey(L'V', true);   // 粘贴完整键路径
            Sleep(150);
            SendKey(VK_RETURN, false);
        }
    }
    err.clear();
    return true;
}

} // namespace cm
