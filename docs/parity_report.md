# 与 cc.exe 规则一致性验证报告

比较对象：`cc.exe` → 内嵌 7z → `CCleaner.exe` 的 `.rsrc` 内 `RT_RCDATA(INI)` 资源，对比 CleanMaster `rules/*.ini`。

## 1. 字节级一致性

| 资源 | RVA | 资源字节 | 本地字节 | SHA256 相同 | 节数(资源/本地) | 缺失节 | 多出节 | 字段差异 |
|---|---|---|---|---|---|---|---|---|
| INI/270/1033 | 0x197D540 | 27273 | 27273 | 是 | 73/73 | 0 | 0 | 0 |
| INI/271/1033 | 0x197CE38 | 1793 | 1793 | 是 | 16/16 | 0 | 0 | 0 |
| INI/273/1033 | 0x1983FD0 | 245981 | 245981 | 是 | 549/549 | 0 | 0 | 0 |

SHA256（资源 / 本地）：

- `system`：`EFFD51753950CC0ABA2601FDC812D9993CF0C3AEEA7DDEFD22A160150D762AF4` / `EFFD51753950CC0ABA2601FDC812D9993CF0C3AEEA7DDEFD22A160150D762AF4`
- `registry`：`1E8BDA2CA0F4A6E65AA7EE4EF4D6DCBA6C83E2CDACB31B239375684AD4E70168` / `1E8BDA2CA0F4A6E65AA7EE4EF4D6DCBA6C83E2CDACB31B239375684AD4E70168`
- `apps`：`038BCED5BB1F0ABC5E1AA4D7F76F9EEFCCE49A52C4BD84ED15BB080B0BA232B5` / `038BCED5BB1F0ABC5E1AA4D7F76F9EEFCCE49A52C4BD84ED15BB080B0BA232B5`

## 2. 规则集合一致性

| 指标 | 数值 |
|---|---|
| 文件规则（system+apps） | 621 |
| 注册表规则 | 15 |
| 含 FileKey 规则 | 366 |
| 含 RegKey 规则 | 209 |
| 含 SpecialKey 规则 | 157 |
| 仅 SpecialKey 规则 | 138 |
| 文件规则 ID 数（JSON/INI） | 620 / 620 |
| 注册表规则 ID 数（JSON/INI） | 15 / 15 |
| 文件规则 ID 集合差异 | 0 |
| 注册表规则 ID 集合差异 | 0 |

## 3. 处理方式对照

| 维度 | cc.exe（样本） | CleanMaster | 结论 |
|---|---|---|---|
| 规则数据 | 资源 INI/270、271、273 | 同一文件字节级复制 | 相同 |
| 规则顺序 | 资源内节顺序 | 按 INI 顺序加载 | 相同 |
| 默认勾选 | `Default=` 字段 | 原样读取 | 相同 |
| FileKey/ExcludeKey/RegKey | INI 声明式 | 同名解析与执行 | 相同（数据层） |
| 环境变量展开 | 扫描前展开 | `ExpandEnvironmentStringsW` | 相同（时机未逐行验证） |
| SpecialKey 处理器 | 代码内 `N_*`/`F_*` | `src/scan/special_handlers.cpp` 重写 | **实现不同，语义按公开布局对齐** |
| 注册表 validator | 代码内 15 个 `R_*` | `src/registry/registry_scan.cpp` 重写 | **实现不同，谓词未逐条验证** |
| 删除方式 | 按规则/占用情况分支 | 隔离/回收站/DeleteFileW/重启删除 | 分支集合相同，选择条件未验证 |
| 最小文件年龄 | 代码内阈值 | 未启用（INI 无该字段） | **可能不同** |
| SQLite 库处理 | 逐表或整库 | 整文件删除 | **可能不同** |
| 下载目录 | 参与清理 | 强制跳过（本机要求） | **有意差异** |
| COMPACT_DATABASES | SQLite VACUUM | 仅登记动作，未执行 | **不同** |

## 4. 无法在此环境验证的部分

1. 同一快照上 cc.exe 与 CleanMaster 的条目/顺序逐项差分（无干净 VM 快照）。
2. `SpecialKey` 与原实现的逐路径一致性（需动态断点或双跑比对）。
3. 15 个注册表 validator 的白名单/排除 GUID 表（需从二进制常量提取对照）。
4. 删除方式选择条件与最小年龄阈值（需动态跟踪 FindFirstFileExW/DeleteFileW）。

## 5. 已确认相同的项

- 规则文件字节完全一致（3/3）。
- 规则节数、节名、ID、LangSecRef、LangRef、Default 完全一致（差异计数为 0）。
- 规则集合无增删（ID 集合差异为 0）。
- SpecialKey 键名全部覆盖，未知键 0。