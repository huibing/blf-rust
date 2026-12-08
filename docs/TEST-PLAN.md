# 测试计划

目标：证明 `blf` crate 与 `binlog.dll` 4.6.4.0 **行为等价**，而不是"看起来能跑"。

等价性定义（按优先级）：

1. **逐字节可复现**：同一输入，Rust 写出的文件与 DLL 写出的文件字节相同（`0x73` 索引对象的 16 字节未初始化区除外，见 `BLF-FORMAT.md` 5.2）。
2. **互相可读**：Rust 写的文件 DLL/CANoe 能读；DLL 写的文件 Rust 能读，且对象流（类型、尺寸、时间戳、顺序）完全一致。
3. **API 语义一致**：返回值、统计字段、`SeekTime` 落点、错误/边界行为一致。

---

## 1. 三层验证

### L1 单元测试（纯 Rust，无外部依赖）

覆盖纯逻辑，不依赖 DLL：

| 用例 | 断言 |
|---|---|
| 文件头解析 | 144 字节各字段偏移、`format_version` 门限判定 |
| 对象头解析 | `LOBG`/`LOBJ` 魔数、`header_size`/`object_size`/`object_type` |
| 对齐规则 | 27 个变长类型 `padding() == size & 3`；其余类型为 0 |
| 容器头 | method 0/2、`uncompressed_size`、`payload_len = size - 0x20` |
| 错误路径 | 非 BLF、截断头、截断容器、非法 method、zlib 损坏 |

### L2a 逐帧比对（最强的一层）

`tools/oracle/compare_frames.py` 让两边解析**同一个文件**，逐帧输出同一行：

```
<index> <type> <timestamp> <flags> <fixed-hex> <blob0-hex> ...
```

- Rust 侧：`examples/frames` 从磁盘记录切出定长部分与各 blob；
- DLL 侧：`tools/oracle/frames.py` 用 `BLPeekObject` + `BLReadObjectSecure` 取内存结构，
  按布局表把指针解引用成 blob（`BLReadObjectSecure` 返回的是内存结构，不是磁盘记录）。

比对覆盖**每一帧**的时间戳、类型、磁盘尺寸、flags、全部定长字段与全部载荷字节。

```powershell
python tools/oracle/compare_frames.py              # 整个语料，逐帧
python tools/oracle/compare_frames.py --per-type   # 每个类型单独一个文件
python tools/oracle/gen_all_types.py               # 重新生成「每类型一条」的语料
```

当前结果：语料 5713 帧，其中 5711 帧完全一致；剩余 2 帧落在上表 124/128 的
DLL 缺陷上（长度字段被 DLL 清零），逐类型模式单独标注为 known quirk。
34 个类型中 31 个完全一致，3 个（102/124/128）为 DLL 读路径缺陷。

### L2b 摘要差分（DLL 作为 oracle）

同一批语料，两边各自产出**结构化摘要**，逐项比对：

```
摘要 = { header 全字段, 对象数, 类型直方图,
         Σobject_size, Σrecord_len, 每对象 (type,size,timestamp) 序列 }
```

- DLL 侧：`tools/oracle/probe.py`（ctypes 调 `BLGetFileStatistics` + `BLPeekObject`/`BLSkipObject`）。
- Rust 侧：`cargo test` 内的 golden 断言 + `examples/dump.rs`。
- 比对脚本：`tools/oracle/compare.py` —— 两边各自产出同格式摘要并 diff：

```powershell
python tools/oracle/compare.py                 # 全部 tests/data/*.blf
python tools/oracle/compare.py --rust-only X   # 只跑 Rust 侧
```

当前结果：4 个语料（CANoe v5、DLL raw、DLL zlib、4000 对象带索引）**全部 MATCH**，
含对象流 `(type,size)` 的 FNV-1a 摘要。

### L3 往返测试（关键）

**CAN 报文往返（100 帧，双向）** —— `tools/oracle/roundtrip_can.py`

```
rust -> dll   examples/write_frames 写 100 帧 -> binlog.dll 逐帧读回
dll  -> rust  binlog.dll 写 100 帧        -> examples/can_frames 逐帧读回
```

期望值不由任何一方提供，而是在脚本里按同一规则重算（时间戳、通道、flags、DLC、
ID、8 字节数据），因此两个方向都是对"独立第三方"的比对。当前结果：

- 两个方向各 100 帧，**全部字段一致**；
- 两个文件解压后的对象流**逐字节相同**（4856 字节，仅索引对象的 16 字节未初始化区被屏蔽）。

纯 Rust 的部分另有 `tests/roundtrip_can.rs`（stored 与 zlib 各一遍），可在 CI 里跑。

其余往返方向：

| 方向 | 做法 | 判据 |
|---|---|---|
| DLL 写 → Rust 读 | `probe_write.py` 生成语料，`cargo test` 解析 | 对象流与 DLL 自读一致 |
| Rust 写 → DLL 读 | Rust 生成语料，`probe.py` 校验 | `BLGetFileStatistics` 全字段一致、对象流一致 |
| Rust 写 → Rust 读 | 属性测试 | 幂等 |
| DLL 写 → Rust 写 | 同参数两路生成 | 字节相同（除已知未初始化区） |

---

## 2. 语料矩阵

必须覆盖的组合（每格至少一个文件，纳入 `tests/data/` 并记录 SHA-256）：

| 维度 | 取值 |
|---|---|
| 压缩级别 | 0（raw）、1、6、9 |
| 索引 | `StoreIndex=1`（默认，写 `0x73`）、`StoreIndex=0` |
| 立即提交 | `BL_WRITE_OPTION_IMMEDIATE_STREAM_COMMIT` 开/关 |
| 应用信息 | `BLSetApplication` 全 0、任意值、边界 255 |
| 时间单位 | `mObjectFlags` = 0（10 µs）、1（1 ns）、2（1 ns 标志位） |
| 对象类型 | 每类至少 1 条；变长类（6/7/8/9/65/71/90/120…）额外测长度 0/1/3/4/5 |
| 对象数 | 0、1、容器边界（刚好填满）、跨容器（>1 容器） |
| 容器 | 单容器、多容器、空容器（DLL 关闭时会写） |
| **跨容器对象** | 必须覆盖：容器容量边界切断一条对象（`dll_indexed.blf` 即此情形） |
| 异常 | 截断在头部/容器头/负载中间、method=1、CRC 损坏、`object_size` 过小 |

CANoe 侧额外固定语料：`tests/data/canoe_test.blf`（v5 头、无索引、zlib level 1、1668 对象）。

---

### L1.5 健壮性（畸形输入）

`tests/robustness.rs` 对语料做**确定性变异**（字节翻转、随机截断、32 位字覆盖、
区间填充）与**纯随机输入**，共 584 例；每例在 `catch_unwind` 中跑完整读流水线
（打开、统计、遍历、读元数据、按时间定位、取索引），要求只返回 `Error` 而不 panic。

另有两个定向用例：`mObjectSize = 0xFFFFFFFF` 与容器 `objectSize = 0xFFFFFFFF`
必须在缓冲前被 `MAX_RECORD_SIZE` 拒绝。

### L1.6 类型化解码

`tests/body.rs`：从 CANoe 语料解出 1000 条 CAN 报文与 334+334 条环境变量并核对字段；
每个编码器写入后解回并逐字段比对；未知类型返回 `Decoded::Raw`；截断记录返回
`Error::Truncated` 而非 panic；`CAN FD` 记录必须是完整 144 字节；
`mHeaderSize = 0x28` 时 `original_timestamp()` 正确。

## 3. 按 API 的验收标准

| API | 验收 |
|---|---|
| `BLCreateFile`/`Ex`/`Ex2` | 打开 CANoe 与 DLL 文件均成功；`Ex2` 回调（`SignalEvent` eStreamInit/Connected/Broken）在对应时机触发 |
| `BLCloseHandle` | 读模式：资源释放；写模式：头部回写 + 索引对象 + flush，产出文件可被 DLL 重读 |
| `BLPeekObject` | 返回 16 字节基础头；容器透明；`0x56→0x01` 降级在 `CANMessagesFormat_v1=1` 时生效 |
| `BLReadObjectSecure` | `expectedSize < object_size` 截断；`>` 时尾部补 0；动态对象分配指针 |
| `BLSkipObject` | 27 类型补对齐；`0x73` 不计数 |
| `BLFreeObject` | 动态对象缓冲区释放，二次调用不崩溃 |
| `BLWriteObject` | 34 个类型逐字节一致；89 个类型走原样路径 |
| `BLSetWriteOptions` | `min(level,9)`；级别 0 → method 0 |
| `BLSetApplication` | 4 字节落位（0x0C/0x0E/0x0F/0x24） |
| `BLSetMeasurementStartTime` | 头部 0x28 处 16 字节一致 |
| `BLGetFileStatistics`/`Ex` | 按调用者 `size` 截断；`objects_read` 随读取递增且不落盘 |
| `BLSeekTime` | 有/无索引两条路径；落点对象与 DLL 相同；进度回调节流符合 `callbackRate`（已覆盖：索引 6 个目标 + 无索引 4 个目标） |
| `BLFlushFileBuffers` | `flags&1` 冲刷容器、`flags&2` commit；产出文件尺寸一致 |
| `BLSetRestorePoint`/`BLMoveToRestorePoint`/`BLClearAllRestorePoints` | 记录/回跳/清空语义（P1 待补） |
| `BLSetNotificationEvent` | 事件在对应状态变化时置位（P3） |
| `BLWriteMetadata`/`BLEnumMetadata` | 已覆盖：单块、跨 2 块、kind 边界 1/7/255；DLL 能读回 Rust 写的元数据；违反"元数据先写"时拒绝 |
| `BLGet/SetProviderOption*` | 已实现为 `ProviderOptions` 注册表；类型不匹配返回 `None`，不静默转换 |

---

## 4. 运行方式

```powershell
# L1 + L2（Rust 侧）
cargo test

# 生成 DLL 侧基准（需要 binlog.dll 与 python）
python tools/oracle/probe_write.py            # 写语料
python tools/oracle/probe.py                  # 读 + 统计摘要
python tools/oracle/readback.py               # 交叉校验
```

`tools/oracle/*.py` 默认指向：

- DLL：`C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\...\x64_Release\binlog.dll`
- 语料：`Demo\Logging\test.blf`

路径可用环境变量覆盖（`BLF_DLL`、`BLF_SAMPLE`）。

---

## 5. 已知会"故意不一致"的地方

| 项 | DLL 行为 | 本 crate | 理由 |
|---|---|---|---|
| 未知压缩方法 | 当作 raw | 报错 `UnsupportedCompression` | 静默错误比失败更危险 |
| `0x73` 索引对象 | 被吞掉，不暴露 | 作为普通对象返回 | 便于诊断与测试 |
| `0x73` 的 16 字节 | 写入未初始化栈数据 | 写 0（P2） | 避免信息泄露与非确定性 |
| 损坏文件 | 尽力重同步 | 立即报错 | 明确失败边界 |

差分测试对上述四项**跳过字节比对**，但必须验证"语义等价"（对象流、统计一致）。