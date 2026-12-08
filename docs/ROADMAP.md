# 距离「Rust 重写全部 API」还差什么

对照物：`binlog.dll` 4.6.4.0（29 个导出）+ `binlog.h`/`binlog_objects.h`。

## 进度（滚动更新）

| 阶段 | 状态 | 交付物 |
|---|---|---|
| P1 读路径收尾 | **完成** | `src/reader.rs` 实现全部读 API 语义；17 个测试；`tools/oracle/compare.py` 对 4 个语料与 DLL **全部 MATCH**（含对象流 digest） |
| P2 写路径 | **完成** | 29 个 packer 全 dump；容器/关闭/索引时序已还原；`src/writer.rs` + `src/record.rs`；**34/34 变长类型与 DLL 逐字节一致**；level 0 文件与 DLL 逐字节一致；DLL 能读回 Rust 写的 level 0/6 文件 |
| P3 外围 API | **基本完成** | metadata 写入/枚举（格式已还原，DLL 能读回 Rust 写的元数据）；provider options 注册表；notification 钩子；**Ex2 回调待做** |
| P4 工程化 | **完成** | 变异/随机输入健壮性测试（584 例，无 panic）、尺寸上限守卫、CI、清单元数据、CHANGELOG、文档零警告、`cargo package` 通过 |

已落地（P1 完成）：

- `src/types.rs`：文件头（含 `0x48` 索引偏移）/ 对象头 / 容器头 / 统计结构 / 对象类型表 /
  4 字节填充规则 / 时间戳归一化 / 24 字节索引条目 / `Position`。
- `src/reader.rs`：流式读取；**容器负载拼成连续字节流**（对象可跨容器）；
  容器透明解压；`0x73` 不计数；`next_object`/`next_object_into`/`skip_object`；
  `position`/`seek_to_position`/`rewind`/`set_restore_point`/`move_to_restore_point`/
  `clear_restore_points`/`seek_time`/`seek_time_with_progress`/`index_entries`。
- `tests/reader.rs`：17 项断言，含跨容器对象、索引落点、restore point 往返、无索引顺序扫描。
- `tools/oracle/`：ctypes 探针 + `compare.py` 差分工具（4 个语料全部 MATCH）。
- `examples/dump.rs`：输出可与 DLL 逐行比对的摘要。

P2 已落地：

- `src/writer.rs`：`BlfWriter`（容器分帧 131072、按容量切断记录、zlib/raw、
  关闭时序 flush→index→flush→回写头部、索引条目按 countdown/自适应翻倍生成）。
- `src/record.rs`：`blob_layout()` 覆盖全部 **34 个特殊类型**的磁盘布局
  （固定前缀长度 + 变长 blob 数 + 是否 4 字节填充），以及 `can_message` / `env_var` /
  `app_text` / `event_comment` 四个常用编码器。
- `tests/writer.rs`：9 项断言，含 **level 0 与 DLL 逐字节一致**、跨容器切断往返、
  环境变量/应用文本/注释的字段偏移。
- 差分：`compare.py` 显示 DLL 对 Rust 写出的 level 0 与 level 6 文件给出**完全相同**的摘要。

P2 编码器（本轮补完）：

- `BlobLayout` 现在携带 `lengths`（每个 blob 的长度字段偏移与宽度）、`len_scale`
  （`TEST_STRUCT` 存的是字数）、`forced`（120–123 的 `+0x20 = 0x1E`）、`ptrs`
  （指针槽偏移）与 `size_adjust`（内存结构比磁盘固定部分大多少）。
- `BlobRecord`：通用构造器，自动回填 `mObjectSize`、各长度字段与尾部填充，
  覆盖**全部 34 个变长类型**。
- 便捷编码器：`can_message`、`can_fd_message64`、`env_var`、`app_text`、
  `event_comment`、`ethernet_frame`、`sys_variable`、`global_marker`、
  `trigger_condition`。
- 验证：`tools/oracle/probe_types.py` 把同一份几何与字段喂给 DLL，
  **34/34 类型逐字节一致**；`tests/writer.rs` 固化了其中 5 个黄金记录并做全类型往返。

P2 剩余：无。

P3 已落地：

- `BlfWriter::write_metadata(kind, data)` / `BlfFile::read_metadata()`：
  按 0x800 分块、以 type 65 对象承载，字段 `+0x20/+0x24/+0x28`；
  强制"元数据必须先于其它对象"（与 DLL 一致），违反返回 `Error::MetadataAfterObjects`。
- `ProviderOptions`：`(provider, name) -> Int|Str|Var` 注册表，6 个导出的等价物。
- `set_notification_event`：容器冲刷时触发的回调钩子。
- 验证：`examples/write_meta` 写出的两个元数据块（22 字节与 3000 字节跨 2 块）
  被 `binlog.dll` 的 `BLEnumMetadata` 完整读回。

P3 剩余：`BLCreateFileEx2` 的 `IBLCallback`（`FUN_180014CF0`，1762 字节）——
需要还原 `eStreamInit` / `eStreamConnected` / `eStreamBroken` 的触发时机与参数。

P4 已落地：

- `tests/robustness.rs`：确定性变异（翻转/截断/字覆盖/填充）+ 随机输入，
  共 584 例，全部在 `catch_unwind` 内运行，要求只返回 `Error` 而不 panic。
- `MAX_RECORD_SIZE`（64 MiB）守卫：畸形 `mObjectSize` 不再触发大块分配。
- `Cargo.toml`：`[lints]` 统一管理（`unsafe_code = "forbid"`、`missing_docs`、
  clippy pedantic），元数据齐全；`cargo package` 通过（57 文件）。
- `.github/workflows/ci.yml`：三平台 × (stable, 1.85)，fmt / clippy -D warnings /
  test / doc / package。
- `CHANGELOG.md`、`LICENSE-MIT`、README 重写（含读写示例与验证说明）。
- `cargo doc --no-deps` 零警告。

P1 关键结论（补进了 `BLF-FORMAT.md`）：

1. 对象**会跨容器**，读取侧必须把负载串成连续流（早期模型遗漏，已修正）。
2. 索引位置记录在文件头 `0x48`，条目 24 字节 `{u64 ts, u64 容器偏移, u32 容器内偏移, u32 -1}`。
3. 还原点 = 同一对位置（16 字节），仅在 Read/Skip 之后可设置。

结论：**当前成果可支撑只读解析器，不足以支撑全 API 重写。**

覆盖率（按导出计）：可直接动手 13 / 部分 7 / 未分析 9。

---

## 1. 可直接写（证据充分，字节级 + 反编译双验）

| 导出 | 依据 |
|---|---|
| `BLCreateFile` / `BLCreateFileEx` | 144B 头解析、INI 选项、流/缓存建立（`FUN_180014730`） |
| `BLPeekObject` | `FUN_180010fe0` + 容器递归 `FUN_180011340` |
| `BLReadObject` / `BLReadObjectSecure` | `FUN_180018f90`（memcpy + 尾部补零）、`FUN_18000dd30` 分派 |
| `BLSkipObject` | `FUN_18000e0f0`，27 个变长类型 + `mObjectSize & 3` 对齐 |
| `BLFreeObject` | `FUN_18000c250` |
| `BLGetFileStatistics` / `Ex` | 结构在 `+0x190`，按调用者 `size` 截断拷贝 |
| `BLSetApplication` | 写 `0x0C/0x0E/0x0F/0x24` |
| `BLSetWriteOptions` | `min(level,9)` → `+0x65` |
| `BLFlushFileBuffers` | `flags&1`→冲刷容器，`flags&2`→`IStream::Commit` |
| `BLCloseHandle`（读模式） | `FUN_180016EC0`（87B，小） |

磁盘格式侧已确定：文件头 144B、容器 32B 头 + 4B 对齐、对象 16B 基础头、变长类型 4B 对齐、
环境变量 40B 固定 + name + data、type 115 索引对象、压缩 method 0/2、zlib 1.2.3 一次性 inflate。

---

## 2. 部分掌握（结构已知，细节不足）

| 导出 | 已有 | 还缺 | 影响 |
|---|---|---|---|
| `BLWriteObject` | 123 项分派表全解、29 个 packer 地址、通用路径 | **29 个 packer 内部字段编排（只读了 2 个）**；34 个类型的 on-disk 布局 | 致命：写出的文件 CANoe 读不了 |
| `BLCloseHandle`（写模式） | 入口 `FUN_18001A910`（534B）未读 | 头部回写（fileSize/objectCount）、索引对象写出、flush 顺序 | 致命：写文件尾部不正确 |
| `BLSeekTime` | 索引扫描、暂存对象、进度回调节流 | 索引条目 `+0x10` 字段语义（24B 条目只确认 2/3） | 中：seek 精度/正确性 |
| `BLSetMeasurementStartTime` | 写头部时间字段 | 精确字段与 `SYSTEMTIME`→内部表示 | 低 |
| `BLSetRestorePoint` / `BLMoveToRestorePoint` / `BLClearAllRestorePoints` | 向量结构（16B/条）、`FUN_180019390`/`FUN_180016690` | 三条路径的完整语义（越界、容器切换） | 中 |
| `BLCreateFileEx2` | 句柄对象构造 | `IBLCallback`/`IBLCallback2` 回调时机；`server/host` 分支 `FUN_180014CF0`（1762B）未读 | 中（若不需要网络/回调可降级） |

---

## 3. 完全未分析

| 导出 | 实现 | 说明 |
|---|---|---|
| `BLWriteMetadata` | `FUN_18001ACF0`（359B） | 未文档化：按 0x800 分块的 `LOBJ`(hdrSize=0x20) 对象，`objSize = chunk + 0x38` |
| `BLEnumMetadata` | `FUN_180015540`（493B） | 上述对象的读取/枚举 |
| `BLGetProviderOptionInt/Str/Var` | 3 个（约 300–400B） | `IBLOption`/`VBLOption*` 对象族，与 BLF 格式无关 |
| `BLSetProviderOptionInt/Str/Var` | 3 个 | 同上 |
| `BLSetNotificationEvent` | 小 | 事件触发时机（读/写/断流） |

---

## 4. 跨切面（不是函数级，但决定能否“行为等价”）

1. **返回码语义**：成功/失败用 `BOOL`，但内部大量返回 `HRESULT`（`0x80004001/0x80004005`），
   哪些情况映射成 `FALSE` 需逐 API 列表化。
2. **句柄校验**：`[+0x50] == 0x1234567`。Rust 用类型系统即可，无需复刻魔数。
3. **线程安全**：`CComMultiThreadModel` + `EnterCriticalSection`（`InitializeCriticalSectionAndSpinCount` 被导入）。
   是否对同一句柄并发读/写需要明确（Rust 侧建议 `&mut self` 独占）。
4. **对象头两个版本**：`mHeaderSize = 0x20`（`VBLObjectHeader`）与 `0x28`（`VBLObjectHeader2`，
   多 `mOriginalTimeStamp`），写入侧对 `0x20/0x28` 有专门分支。
5. **时间单位**：`mObjectFlags & 1` → 10µs，`& 2` → 1ns；`×10000` 归一化在 `0x14610` 有独立小函数。
6. **INI 选项**：`SETTINGS/CANMessagesFormat_v1`（默认 0）、`SETTINGS/StoreIndex`（默认 1），
   路径由 `GetModuleFileNameA` 推导。Rust 侧要决定：读取同样 .ini，还是改成显式配置。
7. **统计结构版本协商**：`memcpy(min(caller_size, obj_size))`，Rust 侧可用 `#[repr(C)]` + size 校验。

---

## 5. 建议路线（按依赖排序）

### P1 读路径收尾 → 可交付只读 crate
- 索引条目 `+0x10` 字段；`FUN_180016EC0`（读关闭）；restore point 三条路径。
- 交付：`blf::Reader`（open/peek/read/skip/free/statistics/seek）+ 对 `test.blf` 与 DLL 逐对象比对。

### P2 写路径核心 → 可交付读写 crate
- 逐个 dump 29 个 packer，产出**「类型 → on-disk 字段表」**（这是本项目的核心资产）；
- `FUN_18001A910`（写关闭：头部回写 + 索引写出 + flush 顺序）。
- 交付：`blf::Writer`，并用差分测试证明双向兼容：
  Rust 写 → DLL 读（对象数/类型/时间戳/统计一致）；DLL 写 → Rust 读。

### P3 外围 API
- metadata 两个、provider options 六个、notification event、`BLCreateFileEx2` 回调与 server/host 分支。
- 若只要 BLF 兼容，provider options 可判定为 out-of-scope（与文件格式无关）。

### P4 工程化
- crate 结构、`#![deny(unsafe_code)]`（纯 safe 实现）、fuzz（对不可信 BLF）、
  与 DLL 的差分回归（复用 `blf-re/probe*.py` 的 ctypes 探针）。

---

## 6. 关键提醒

- **“完整反编译”≠“完整理解”**：1519 个函数已 100% 反编译，但语义覆盖约 40%。
  缺口集中在**写入侧的字段编排**——这正是“能读”和“能写”的分界线。
- 最省力的验证方式不是读代码，而是**差分测试**：先用 DLL 生成基准文件集
  （各压缩级别、各对象类型、空索引/非空索引、大小写边界），Rust 实现逐字节对齐；
  再用 Rust 生成、DLL 校验。这个闭环能把“理解偏差”立刻暴露出来。

## 附：类型化 body 解码（已完成）

`Object::decode()` 返回 `Decoded`，覆盖 8 类结构：

| 类型 | 结构 | 说明 |
|---|---|---|
| 1 | `CanMessage` | 48 字节定长 |
| 2 | `CanErrorFrame` | 36 字节定长 |
| 100/101 | `CanFdMessage64` | **144 字节定长**（无专用 packer，整结构原样写），`mValidDataBytes` 决定有效载荷 |
| 6/7/8/9 | `EnvironmentVariable` | 附带 `EnvValue::{Int,Double,String,Data}` 解释 |
| 65 | `AppText` | 文本从 `+0x30` 开始，磁盘上无 NUL |
| 71 | `EthernetFrame` | MAC/通道/方向/TPID/TCI + 载荷 |
| 72 | `SystemVariable` | 类型 + 名称 + 数据 |
| 92 | `EventComment` | 被注释对象类型 + 文本 |

其余类型返回 `Decoded::Raw`，`Object::data` 仍然可用。`Object::original_timestamp()`
在 `mHeaderSize >= 0x28` 时给出 `VBLObjectHeader2::mOriginalTimeStamp`。

顺带修掉一个真 bug：`write_record` 会按 `(len-16)&3` 再补一次 padding，而
`BlobRecord::encode()` 已经补过，导致变长记录（如以太网帧）后多出 2 字节、读回时错位。
现在规则统一为「`write_record` 写入完整记录、不再补 padding」，因为所有需要 padding
的类型都有 blob 布局，padding 由编码器负责。
