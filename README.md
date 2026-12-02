# FKCleaner

FKCleaner 是一个 Windows 系统清理与启动项管理工具，使用 C++17 与 Win32 编写，提供图形界面与命令行两套入口。

项目的规则与判定行为来自对 CCleaner 6.13.0.10517（样本 `cc.exe`）的静态提取：清理分类、包含/排除模式、默认勾选状态、注册表校验项都取自样本资源，而不是凭经验编写。目标是在同一台机器、同一份系统状态下，产出与样本一致的扫描与清理结果。

- 语言/工具链：C++17、MSVC v143、CMake 3.27+，先构建 Win32(x86)
- 界面：Win32 原生控件（列表、导航、进度条），无跨语言封送
- 依赖：仅 Windows 系统库（advapi32、shell32、ole32、taskschd、bcrypt 等），无第三方运行时
- 离线运行：不联网、不集成遥测、不做自动更新

## 功能

| 模块 | 能力 |
|---|---|
| 清理 | 621 条文件规则，按分类统计可释放空间；支持隔离区、回收站、直接删除、重启删除；默认排除下载目录 |
| 注册表 | 15 类无效项扫描（共享 DLL、卸载残留、MUI 缓存、启动项、文件扩展名、打开方式等）；修复前逐键导出 `.reg` 备份 |
| 启动项 | 枚举 Run/RunOnce/Run32、启动文件夹、计划任务、右键菜单四类来源；支持启用、禁用、删除、定位 |
| 注册表备份 | 整键备份为 `.hiv`（管理员）或 `.reg`（非管理员回退）；按快照整体还原 |
| 图形界面 | 清理、注册表、启动项、注册表备份四个分页；双击条目定位文件或注册表键；耗时操作全部后台线程执行 |

## 规则来源

样本 `cc.exe` 并不是 CCleaner 主体，而是 UPX 自解压启动器，真实引擎位于其内嵌 7z 中的 `CCleaner.exe`。规则表不是代码内的结构体数组，而是 `.rsrc` 里的三个明文 INI 资源：

| 资源 | 内容 | 节数 |
|---|---|---|
| `INI/270/1033` | System Cleaning file | 72 |
| `INI/271/1033` | Registry Cleaning file | 15 |
| `INI/273/1033` | Applications Cleaning file | 549 |

提取结果原样保存在 `rules/system.ini`、`rules/registry.ini`、`rules/apps.ini`，与本机样本资源逐字节一致（SHA-256 相同）。派生产物：

- `rules/files.json`：621 条文件规则的 JSON 映射
- `rules/registry.json`：15 条注册表校验规则
- `rules/protectlist.json`：52 项受保护目录/键
- `rules/map.csv`：636 行，逐条追溯资源地址、原始字段与验证方式

声明式字段（FileKey、ExcludeKey、RegKey、Detect、Default 等）由规则加载器直接解释；157 条含 `SpecialKey` 的规则由 `src/scan/special_handlers.cpp` 中对应的浏览器/应用处理器展开（Chromium 系、Firefox、IE、Office、Spotify 等）。

## 目录结构

```
CleanMaster/
  CMakeLists.txt
  res/                图标、清单、版本信息
  rules/              提取出的 INI、JSON、map.csv、保护名单
  docs/               fidelity.csv、diff_report.md、parity_report.md
  src/
    core/             规则模型、INI/JSON 解析、路径与字符串工具、日志
    scanner/          文件扫描、通配匹配、排除判断、大小统计
    scan/             SpecialKey 处理器（浏览器与应用存储布局）
    cleaner/          删除动作、隔离区
    registry/         枚举、validator、修复、备份导出
    startup/          四类启动项来源、启停与删除
    backup/           注册表 .hiv/.reg 备份与还原
    ui/               Win32 界面
    cli/              命令行入口
  tests/              单元测试（58 项）
```

## 构建

需要 Visual Studio 2022（MSVC v143）与 CMake 3.27 以上。

```powershell
$P = "C:\Users\Yayoi\Desktop\Dream\yh\CleanMaster"
cmake -S $P -B "$P\build" -G "Visual Studio 17 2022" -A Win32 -DCLEANMASTER_BUILD_TESTS=ON
cmake --build "$P\build" --config Release
ctest --test-dir "$P\build" -C Release --output-on-failure
```

产物：`build\Release\FKCleaner.exe`（GUI + CLI 同一可执行文件），规则文件会自动复制到输出目录的 `rules\`。

直接运行单元测试：

```powershell
& "$P\build\Release\cm_tests.exe"
```

## 使用

不带参数启动图形界面，左侧导航切换四个页面。所有扫描与清理均在后台线程执行，界面不会阻塞。

命令行示例：

```powershell
$CM = "C:\Users\Yayoi\Desktop\Dream\yh\CleanMaster\build\Release\FKCleaner.exe"

# 分析（默认跳过 Downloads）
& $CM --analyze --category all --report "$P\build\report.json"

# 清理指定分类，写入隔离区
& $CM --clean --category 3003 --yes --quarantine

# 注册表扫描 / 修复
& $CM --registry --scan
& $CM --registry --fix --backup "D:\RegBackup" --quarantine

# 注册表备份与还原
& $CM --registry --backup --scope all
& $CM --registry --restore --dir "C:\ProgramData\FKCleaner\Backups\registry\<时间戳>"
& $CM --registry --restore --file "...\HKCU.reg" --scope HKCU

# 启动项
& $CM --startup --scan
& $CM --startup --disable --name "Riot Vanguard" --source Run
& $CM --startup --delete --name "某任务" --backup "D:\StartupBackup"

# 隔离区还原
& $CM --restore --quarantine <隔离区ID>
```

退出码：`0` 全部成功，`1` 部分失败，`2` 参数错误，`3` 需要管理员，`4` 备份失败已中止。

## 数据与安全

- 隔离区：`%ProgramData%\FKCleaner\Quarantine\<guid>\`
  - `manifest.json`：原始路径、大小、SHA-256、时间
  - `manifest.tsv`：还原用清单
  - `files\`：隔离的文件与 `.reg` 备份
- 注册表备份：`%ProgramData%\FKCleaner\Backups\registry\<时间戳>\`，含 `manifest.json` 与 `.hiv`/`.reg`
- 修复备份：`%ProgramData%\FKCleaner\Backups\regfix\<时间戳>\`
- 启动项删除备份：`%ProgramData%\FKCleaner\Backups\startup\`
- 日志：`%ProgramData%\FKCleaner\Logs\fkcleaner.log`
- 清理 `%windir%`、`%ProgramFiles%`、HKLM/HKCR 相关项需要管理员；未提权时返回 3
- 下载目录默认不扫描、不清理；需要恢复样本行为时加 `--include-downloads`

## 验证现状

本机实测（Windows 11，Win32 Release）：

| 项 | 结果 |
|---|---|
| 规则与样本资源比对 | 三个 INI 字节相同，节名/ID/默认勾选差异 0 |
| 构建 | 零错误，`/W4` 零警告 |
| 单元测试 | 58/58 通过 |
| 分析 | 11 个分类、约 2600 项、约 2.2 GB |
| 注册表扫描 | 15 个 validator 全部执行 |
| 启动项 | 232 项（含计划任务与右键菜单），启停/删除/备份实测通过 |
| 注册表备份还原 | `.reg` 快照还原成功，键值读回一致 |

未完成部分见 `docs/diff_report.md`：同一快照上与 cc.exe 的逐项差分尚未执行；`SpecialKey` 处理器与 15 个 validator 按公开语义实现，未与二进制逐函数对拍；`COMPACT_DATABASES` 只登记动作，未做 SQLite VACUUM。

## 与任务书技术栈的偏差

| 要求 | 实际 | 原因 |
|---|---|---|
| Catch2 | 自包含断言测试框架 | 构建机无法拉取外部依赖，断言语义等价 |
| spdlog | 内置轻量文件日志 | 避免第三方依赖 |
| SQLite | JSON/TSV 索引 | 同上 |
| Direct2D/DirectWrite | Win32 标准控件 | 功能完整，未做 D2D 皮肤 |

## 规则归属

`rules/` 下的 INI 内容提取自 CCleaner 6.13.0.10517 的安装包资源，原始规则版权归 Piriform Software Ltd 所有。本仓库对其做的是格式转换与行为复刻，用于兼容性与对照测试。
