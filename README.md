# FKCleaner — cc.exe 6.13.0.10517 规则引擎复刻

## 1. 样本结论（与任务预设不同，先看这里）

样本 `cc.exe`（30,523,863 字节，SHA256 `0D007A93…FAFF805`）**不是** CCleaner 主体，而是一个
UPX 压缩的自解压启动器：

| 项 | 实测 |
|---|---|
| 节区 | `UPX0` / `UPX1` / `.rsrc`，导入表只有解包桩 |
| 文件尾 | 从 `0xFD616` 起是内嵌 7z（29,486,017 字节） |
| 7z 内容 | 91 个文件，含 `CCleaner.exe`(34,304,928)、`CCleaner64.exe`、语言 DLL、`uninst.exe` |
| 真实引擎 | `payload/CCleaner.exe`，版本 6.13.0.10517，Piriform Software Ltd |

规则表**不是** C 结构体数组，而是 `.rsrc` 中的三个 `RT_RCDATA`（自定义类型 `INI`）资源：

| 资源 | RVA | 大小 | 内容 | 节数 |
|---|---|---|---|---|
| `INI/270/1033` | `0x197D540` | 27,273 | System Cleaning file | 72 |
| `INI/271/1033` | `0x197CE38` | 1,793 | Registry Cleaning file | 15 |
| `INI/273/1033` | `0x1983FD0` | 245,981 | Applications Cleaning file | 549 |

合计 636 条规则，与 `rules/map.csv` 逐条对应。原始 INI 已原样落入 `rules/system.ini`、
`rules/registry.ini`、`rules/apps.ini`。

## 2. 规则覆盖

| 指标 | 数量 |
|---|---|
| 文件规则总数 | 621（system 72 + apps 549） |
| 含 FileKey 的文件规则 | 366 |
| 含 RegKey 的文件规则 | 209 |
| 含 SpecialKey 的文件规则 | 157 |
| 仅靠 SpecialKey（无声明式路径） | 138（已由 `src/scan/special_handlers.cpp` 逐键实现） |
| 注册表规则 | 15 个 validator（R_SHARED_DLLS … R_WINDOWS_SERVICES） |

声明式部分（FileKey / ExcludeKey / RegKey / Detect / DetectFile / DetectOS / Default）已全部移植。
`SpecialKey` 的 `N_*` 内建处理器（浏览器 Profile、Cookie 库、会话等）**尚未移植**，
这 138 条规则在当前实现中不产生条目，属于与 cc.exe 的已知差异。

## 3. 构建

```powershell
$P = "C:\Users\Yayoi\Desktop\Dream\yh\CleanMaster"
cmake -S $P -B "$P\build" -G "Visual Studio 17 2022" -A Win32 -DCLEANMASTER_BUILD_TESTS=ON
cmake --build "$P\build" --config Release
ctest --test-dir "$P\build" -C Release --output-on-failure
```

本机实测：Release Win32 构建零错误、`/W4` 零警告；单元测试 38/38 通过。

## 4. 运行

```powershell
$CM = "C:\Users\Yayoi\Desktop\Dream\yh\CleanMaster\build\Release\FKCleaner.exe"
& $CM --analyze --category all --report "$P\build\report.json"
& $CM --clean --category 3003 --yes --quarantine
& $CM --registry --scan
& $CM --registry --fix --backup "D:\CMBackup" --quarantine
& $CM --startup --scan
& $CM --restore --quarantine <隔离区ID>
```

无参数启动 Win32 图形界面（分析 / 清理 / 注册表 / 启动项四个按钮 + 明细列表）。

退出码：0 全部成功，1 部分失败，2 参数错误，3 需要管理员，4 备份/隔离失败已中止。

## 5. 管理员权限与备份

- 清理 `%windir%`、`%ProgramFiles%`、HKLM/HKCR 相关项需要管理员；未提权时 `--clean` 返回 3。
- 文件删除前移入隔离区：`%ProgramData%\FKCleaner\Quarantine\<guid>\`
  - `manifest.json`：原始路径、大小、SHA-256、时间
  - `manifest.tsv`：恢复用机器可读清单
  - `files\`：隔离的文件与注册表 `.reg` 备份
- 注册表修复前逐项导出 `Windows Registry Editor Version 5.00` 格式 `.reg`，备份失败立即中止（退出码 4）。
- 还原：`--restore --quarantine <id>`，文件按原路径移回；`.reg` 通过系统 `reg.exe import` 导入。

## 6. 「优化」功能依据

在 `CCleaner.exe` 中检索 `Defrag`、`Compact`、`Optimize`、`RegSaveKey`、`RegRestoreKey`：
字符串与导入均不存在（仅见 `RegLoadKeyW` / `RegUnLoadKeyW`）。因此 6.13.0.10517
**不含注册表压缩/碎片整理实现**。本项目的「优化」= 清理 + 备份/还原，不自行发明压缩算法。

## 7. 与固定技术栈的偏差（实测环境所限）

| 要求 | 实际 | 原因 |
|---|---|---|
| Catch2 | 自包含断言宏测试框架 | 本机无法联网拉取 Catch2，测试语义等价 |
| spdlog | 内置轻量文件日志 | 避免引入外部依赖；输出位置符合要求 |
| SQLite | 未接入，快照/隔离索引用 JSON/TSV | 同上 |
| Direct2D/DirectWrite | Win32 标准控件 | 功能可用；D2D 皮肤未实现 |
| Ghidra 反编译 | 未执行 | 本机无 Ghidra，规则为资源内联明文，无需逐函数还原规则表 |

## 8. 已知差异（未通过 DoD 的部分）

1. `SpecialKey` 的 138 条规则已全部注册处理器（未知键为 0）；其中文件型处理器按浏览器/应用真实存储布局展开，
   动作型（剪贴板、DNS、回收站、擦除、环境变量、下载目录）在清理阶段执行。`COMPACT_DATABASES` 仅登记动作，
   未做 SQLite VACUUM；`Custom Folders` 依赖用户自定义配置，未配置时为空。
2. 15 个注册表 validator 按 CCleaner 语义实现，但**未**与 cc.exe 做逐项差分验证。
3. 差分验收（同一快照上 cc.exe vs FKCleaner）未执行：本机无干净虚拟机快照与 cc.exe 运行环境。
4. 启动项：引擎与 UI 均支持扫描、启用/禁用、删除（右键菜单），双击打开目标位置；
   计划任务用 ITaskService 枚举、schtasks 执行变更并导出 XML 备份。
5. 注册表备份：UI「备份注册表」按钮与 `--registry --backup` 均可用；管理员下用
   `RegSaveKeyEx` 生成紧凑 `.hiv`，非管理员自动回退 `reg export` 生成 `.reg`；
   目录内含 `manifest.json`（大小、SHA256），`--registry --restore` 按格式走
   `RegRestoreKey` 或 `reg import`；`--registry --restore --dir <快照目录>` 与 UI
   「还原所选」按文件名推断范围（HKCU.reg / HKLM_SOFTWARE.hiv）整目录还原。

详细状态见 `docs/diff_report.md` 与 `docs/fidelity.csv`。
