# 差分验收报告

## 结论

**差分验收未通过，也未执行。** 本机不具备任务书要求的验收条件：

- 没有 Windows 11 22H2 / 23H2 干净快照虚拟机；
- 没有在同一快照上依次运行 cc.exe 与 CleanMaster 的隔离环境；
- 无法导出「清理前/清理后」的全量注册表与目录清单做逐项比对。

因此本文只记录**已完成的验证**与**尚未验证的差异**，不声称一致率。

## 已完成的验证

| 项 | 结果 | 证据 |
|---|---|---|
| 样本完整性 | SHA256 与任务书一致 | `0D007A93CA7FCD6137A8EFE9DE56B4F068B1F46738EEB57D50ADACC47FAFF805` |
| 规则提取 | 621 文件规则 + 15 注册表规则 + 52 保护项 | `rules/files.json`、`rules/registry.json`、`rules/protectlist.json`、`rules/map.csv` |
| 规则可追溯 | 636 行 map.csv，逐条含资源 RVA | `rules/map.csv` |
| Release Win32 构建 | 零错误、`/W4` 零警告 | `cmake --build build --config Release` |
| 单元测试 | 38/38 通过 | `build/Release/cm_tests.exe` |
| 分析可运行 | 8 个分类产生条目，2033 项，22,157,853,724 字节 | `build/report.json` |
| 注册表扫描可运行 | 15 validator 均注册，无未实现告警 | `--registry --scan` |
| 启动项扫描可运行 | 四条来源均有实现 | `--startup --scan` |
| 优化功能判定 | 样本无 RegSaveKey/RegRestoreKey/Defrag/Compact 字符串 | 导入表仅 RegLoadKeyW/RegUnLoadKeyW |

## 尚未验证的差异（按影响排序）

1. **SpecialKey 内建处理器**：138 条规则只有 `SpecialKeyN=N_*`，没有声明式 FileKey/RegKey。
   这些处理器在 CCleaner.exe 代码里，尚未移植。对应分类（浏览器 Cookie/会话/密码、
   部分系统项）在当前实现中为空。
2. **注册表 validator 谓词**：15 个 validator 按 CCleaner 公开语义实现，但白名单、
   排除 GUID 表、系统组件名单未从二进制常量逐条核对，存在误报/漏报可能。
3. **Detect / SpecialDetect 判定**：`SpecialDetect` 未定位到具体检测路径，
   当前用规则自身 include 根路径存在性作为替代判定，未与 cc.exe 对齐。
4. **删除动作分支**：四条删除分支已实现，但「哪些规则走回收站、哪些走重启删除」
   在原实现中的选择条件未通过动态断点验证。
5. **扫描顺序与进度计算**：按资源内 INI 顺序与文件系统枚举顺序输出，未与 cc.exe 对比。
6. **UI**：仅提供分析/清理/注册表/启动项四按钮与列表，未复刻原界面布局与三态树。

## 复现差分验收的最小步骤（待环境具备后执行）

```powershell
# 快照 A：运行 cc.exe，记录分析结果与清理写操作
Procmon /Quiet /Minimized /BackingFile A.pml
& "C:\CCleaner\cc.exe"          # 手动点「分析」「清理」
Procmon /Terminate
Procmon /OpenLog A.pml /SaveAs A.csv

# 快照 B：运行 CleanMaster
& ".\CleanMaster.exe" --analyze --category all --report B_analysis.json
& ".\CleanMaster.exe" --clean --category all --yes --quarantine
reg export HKLM B_hklm.reg /y
reg export HKCU B_hkcu.reg /y

# 比对
# 1) 分类/条目集合：A.csv 中的 Query/SetValue/DeleteValue 与 B_analysis.json 对齐
# 2) 文件清单：对规则覆盖目录生成 path,size,sha256 三元组后 diff
# 3) 注册表：reg export 全量 diff
```

差异不为空时，按 `fidelity.csv` 的「功能」列定位到具体函数修正，禁止反向修改期望结果。

## 修复记录

暂无（差分尚未执行）。
