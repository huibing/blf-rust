# binlog.dll (Vector BLF Logging) 逆向分析报告

目标：`...\BLF_Logging\VS_Project\x64_Release\binlog.dll`
SHA-256：`17449cb728864d4502e6e49900e52a67d5170c67a48790ce173663c23aef0a9a`
版本：4.6.4.0（ProductVersion 4.6，x64 PE，2017-08-18 链接，ImageBase `0x180000000`）
头文件：`Include\binlog.h` + `Include\binlog_objects.h`（BL API 4.6.4，127 个对象类型）

---

## 0. 方法与证据边界

| 手段 | 说明 |
|---|---|
| 静态反汇编 | 首轮无 Ghidra/IDA 可用，用 `pefile` + `capstone` 自建索引：`.pdata` 得到 **1377 个函数边界**，反汇编 66 754 条指令，建立调用图、IAT 调用、RIP 相对引用与字符串表 |
| **反编译复核** | 第二轮用本机 **Ghidra 12.2 + JDK 25** headless 全量反编译：**1519 个函数，0 失败**（`gh\all_funcs.txt`，1.7 MB C 伪代码）。下文标注“Ghidra 复核”的结论来自该轮 |
| **REA Evidence** | 第三轮用 **REA 6.7.0 + Ghidra 12.1.4**（REA 认证版本）对 6 个关键函数产出规范 Evidence（`rea\fn_*.json`），见 10.4 节 |
| 结构恢复 | 通过 `#pragma pack(8)` 头文件 + 反汇编中的字段偏移 + 真实文件字节三方交叉验证 |
| 运行时验证 | 用 Python `ctypes` 加载本 DLL，对 `Demo\Logging\test.blf` 做只读遍历；并用 DLL 自己写出 `w0.blf`/`w6.blf` 做往返（round-trip）验证 |
| 文档对照 | `Doc\BINLOG-DLL-Manual.pdf`（v1.5）给出 API 语义与 zlib 声明，但**不含**磁盘格式 |

所有地址均为 RVA（加 `0x180000000` 即 VA）。标注“推断”的内容未获运行时或字节级确证。

---

## 1. 一句话结论

`binlog.dll` 是一个 **ATL/COM 外壳 + 手写 BLF 容器编解码器 + 静态链接 zlib 1.2.3** 的实现：
`BLCreateFile` 直接 `new` 一个 696 字节的 `CComObject<VBLFile>` 对象并把指针当 `HANDLE` 返回；
对象内部维护一个 `IStream`、两个带缓冲的 cache 和一个 24 字节/条的时间索引；
`BLPeekObject/BLReadObjectSecure/BLSkipObject` 通过“先读 16 字节对象头 → 遇 `LOG_CONTAINER`(type 10) 就整块 zlib 解压 → 递归读内层对象头”的流水线工作。
**容器对调用者完全透明**：API 只会看到解压后的业务对象。

---

## 2. 导出与对象模型

### 2.1 导出表（29 个，全部 `__stdcall`）

头文件声明 20 个，DLL 实际多出 9 个（头文件版本落后于 DLL）：

| 类别 | 导出 |
|---|---|
| 文件 | `BLCreateFile` / `BLCreateFileEx` / `BLCreateFileEx2` / `BLCloseHandle` |
| 读 | `BLPeekObject` / `BLReadObject` / `BLReadObjectSecure` / `BLSkipObject` / `BLFreeObject` |
| 写 | `BLWriteObject` / `BLSetWriteOptions` / `BLSetApplication` / `BLSetMeasurementStartTime` / `BLFlushFileBuffers` |
| 统计 | `BLGetFileStatistics` / `BLGetFileStatisticsEx` |
| 定位 | `BLSeekTime` |
| **未声明** | `BLSetRestorePoint` / `BLMoveToRestorePoint` / `BLClearAllRestorePoints` / `BLSetNotificationEvent` / `BLWriteMetadata` / `BLEnumMetadata` / `BLGetProviderOptionInt|Str|Var` / `BLSetProviderOptionInt|Str|Var` |

### 2.2 句柄 = C++ 对象指针

每个导出都是同一段“守卫 + 转发”代码（例：`BLPeekObject` @ `0xb5c0`）：

```asm
test rcx, rcx
je   fail
cmp  dword ptr [rcx+0x50], 0x1234567   ; 魔数校验
jne  fail
...
jmp  <实现>
```

- `0x1234567` 位于对象 `+0x50`，是**句柄合法性校验**（不是文件内容）。
- `BLCreateFileEx2` @ `0xb040`：`operator new(0x2B8)` → 装两个 vtable（`0x45920`、`0x45958`，多继承）→ 调用 `Open` @ `0x159b0`。
- RTTI 字符串揭示类层次：`VBLFile`、`VFileStream`、`VDataCache`、`VScratchCache`、`VLoggingSystemTime`、`IBLOption`/`VBLOptionInt|Str|Var`、`IBLCallback`/`IBLCallback2`。
  该对象是 `CComObject<VBLFile>`（ATL），但 C API 路径**绕过 COM 激活**，直接 new（DLL 同时导出 `DllGetClassObject`，保留 COM 注册路径）。

### 2.3 `VBLFile` 关键成员布局（逆向所得，非官方）

| 偏移 | 含义 |
|---|---|
| `+0x00 / +0x08` | 两个 vtable（`CComObject<VBLFile>` 主表 + 次基类表） |
| `+0x50` | `0x01234567` 句柄魔数 |
| `+0x58 … +0xE8` | **磁盘文件头的内存镜像（144 字节）** |
| `+0x65` | 写入压缩级别（也回写到文件头 `0x0D` 字节） |
| `+0xE8` | 首容器大小提示（用于分配初始缓冲，`+0x1000` 余量） |
| `+0xF0` | `VDataCache*`：原始文件流缓存（容量 = `[+0xE8]+0x1000`） |
| `+0x128 / +0x130 / +0x138` | 当前对象缓冲指针 / 容量 / “已缓存”标志 |
| `+0x150` | `IStream*`（文件流） |
| `+0x180` | `VScratchCache*`：容器**解压后**负载缓存 |
| `+0x190` | `VBLFileStatistics`/`Ex` 实体（首 DWORD 为结构大小） |
| `+0x1A8 / +0x1AC` | `mObjectCount` / `mObjectsRead` |
| `+0x230` | `dwDesiredAccess` |
| `+0x23C` | `CANMessagesFormat_v1` 开关（INI） |
| `+0x240` | Peek(0)/Read-Skip(1) 标志 |
| `+0x250` | 当前容器在文件中的起始偏移 |
| `+0x268` | 还原点 `std::vector`（16 字节/条：文件偏移 + 对象序号） |
| `+0x280` | `StoreIndex` 开关（INI） |
| `+0x288 / +0x290 / +0x2A0` | 时间索引 `vector` 的 begin / end / 每段对象数（**24 字节/条**） |

---

## 3. 磁盘格式（实测确认）

### 3.1 文件头：144 字节，`"LOGG"`

`sub_14730`（打开/创建文件）先读 8 字节校验 `0x47474F4C`（"LOGG"），再读 `headerSize-8 = 136` 字节到 `+0x60`，然后逐字段拷入统计区。用 `test.blf` 实测：

```
0000  4c 4f 47 47  "LOGG"
0004  90 00 00 00  headerSize = 144
0008  05 00 00 00  headerVersion = 5
000C  02 01 07 05  appID=2, [0D]=压缩级别=1, appMajor=7, appMinor=5
0010  50 3B 00 00 00 00 00 00   fileSize        = 15184
0018  94 60 01 00 00 00 00 00   uncompressedSize= 90260
0020  84 06 00 00                 objectCount     = 1668
0024  9E 00 00 00                 appBuild        = 158
0028  SYSTEMTIME measurementStartTime = 2010-09-07 05:03:08.033
0038  SYSTEMTIME lastObjectTime       = 2010-09-07 05:03:08.046
0048  … 72 字节保留 …（至 0x90）
```

要点（与头文件/manual 的差异）：

- **`0x0D` 不是 app 字段，而是写入时使用的压缩级别**。`BLSetWriteOptions` 实现 @ `0x19530`（先校验 `GENERIC_WRITE`）把 level `min(level,9)` 存到 `[obj+0x65]`；容器压缩时 `0x198DE` 又从 `[obj+0x65]` 取该值传给 deflate。我们写 `level=6` 的文件，头部 `0x0D=06`；CANoe 写的 `test.blf` 为 `01`（对应 zlib 头 `78 01`，FLEVEL=0）。
- **`0x08` 是“格式/能力版本戳”，不是读取用的 headerVersion**。语义上全库只有两处使用（其余出现都是把 144 字节头整体读进 `+0x58` 缓冲）：
  创建时写入常量 `0x003DF4F0`（`0x16F20` 之前的 `0x14A9B` 路径），以及索引重建时判门限
  `if (obj->[0x60] < 0x3D3268) return;`（`FUN_180016F20`）。
  即：**只有 `0x08 >= 0x3D3268` 的文件才会去重建“序列化时间索引”（type 115）**。
  CANoe 的 `test.blf` 写 `5`（< 阈值）→ 不做索引重建，文件里也确实没有 type 115 对象；
  本 DLL 写 `0x3DF4F0`（≥ 阈值）→ 自己的文件带索引。数值的具体编码仍未解（见 8 节）。
- **`mObjectsRead` 不落盘**：只在内存 `+0x1AC` 累加（实测打开时为 0，遍历 1668 个对象后变 1668）。`0x24` 处是 `appBuild`，不是 objectsRead。
- `uncompressedSize = 144（文件头） + Σ(32 + 每个容器解压后大小)`：`144+32+90084 = 90260` ✓。
- **`0x48` 是索引容器的文件偏移**（u64，0 表示无索引）。`BLSeekTime` 直接跳到这里读索引，
  不必扫描全文件；CANoe 的 `test.blf` 该处为 0。实测：DLL 写出的文件为 `400` / `19432`，
  正好等于索引容器的起始偏移。

### 3.2 容器对象（type 10）：32 字节头 + 负载

`test.blf` 的第一个对象（文件偏移 `0x90`）：

```
4c 4f 42 4a  "LOBJ"
10 00        headerSize    = 16（仅基础头）
01 00        headerVersion = 1
c0 3a 00 00  objectSize    = 15040
0a 00 00 00  objectType    = 10  (BL_OBJ_TYPE_LOG_CONTAINER)
02 00 00 00  compressionMethod = 2 (zlib/deflate)
00 00 00 00  reserved
e4 5f 01 00  uncompressedSize = 90084
00 00 00 00  reserved
78 01 95 dd …  ← 负载（zlib 流），15008 字节
```

处理逻辑在 `func_11340`（容器处理器）：

```
if (hdr->mObjectType != 10) return 1;                  // 普通对象直通
…
n = 0x20 - hdr->mHeaderSize;                            // 再读 16 字节容器扩展头
read(&hdr[0x10], n);
payloadLen = hdr->mObjectSize - 0x20;
if (hdr->mCompressionMethod == 2) {                     // +0x10 == 2 → zlib
    tmp = new VDataCache(payloadLen);  read(tmp, payloadLen);
    if (scratch->capacity() <= hdr->uncompressedSize) 重建 scratch;
    func_116c0(scratchBuf, uncSize, tmpBuf, payloadLen); // inflate
    payloadLen = hdr->uncompressedSize;
} else {                                                // 其它值 → 视为未压缩
    …直接把 payloadLen 字节读进 scratch…
}
scratch->setOffset(0); scratch->setAvailable(payloadLen);
func_10fe0(obj, hdr);                                   // 递归读内层第一个对象头
```

**压缩级别 0 = 方法 0（原样存储），>0 = 方法 2（zlib）**——用 DLL 自身写 `w0.blf`/`w6.blf` 双向验证：

| level | 容器 `objectSize` | `+0x10` | `+0x18` | 负载 | 解压 |
|---|---|---|---|---|---|
| 6 | 123 | 2 | 192 | 91 字节 `78 9C …` | `zlib.decompress` → 192 ✓ |
| 0 | 224 | 0 | 192 | 192 字节，直接是 `LOBJ…` | 无需解压 ✓ |

**容器负载同样 4 字节对齐**（Ghidra 反编译新发现，`FUN_180011340`）：

```c
payloadLen = hdr->mObjectSize - 0x20;
read(payload, payloadLen);
if ((payloadLen & 3) != 0) read(&dummy, payloadLen & 3);   // 吞掉填充
```

即下一个容器从 4 字节边界开始，**填充字节不计入 `mObjectSize`**。`w6.blf` 实测三连容器：
`144 (size 123, 91&3=3) → 270`、`270 (size 40, 8&3=0) → 310`、`310 (size 77, 45&3=1) → 388 = EOF` ✓。

### 3.2.1 对象可以跨容器（关键，早期版本遗漏）

容器只是**分帧**，不是记录边界：写入侧把容器缓冲填满到容量为止，**不关心对象是否被切断**。
因此一条对象可能前半在容器 N、后半在容器 N+1。

实测（`dll_indexed.blf`，4000 条 CAN，容器容量 131072）：

```
容器 0 尾部: … 4c 4f 42 4a 20 00 01 00 30 00 00 00 01 00 00 00   ← 对象头，size=48
             00 00 00 00 00 00 00 00 f8 ab 29 00 00 00 00 00   ← 只剩 32 字节，缺 16
容器 1 首部: 01 00 01 08 00 01 00 00 aa ab ac ad ae af b0 b1   ← 正是缺失的 16 字节
```

`binlog.dll` 读该对象时返回的是**真实续接字节**（`aa ab … b1`），不是容器 1 的头部 ——
即读取侧把容器负载串成一条连续字节流，容器头在带外消费。

因此解析器必须：把解压后的负载**顺序拼接**，对象从拼接流中切出；不能假设“一个容器里的对象自成一体”。
Rust 实现用滑动窗口 + span 映射（`src/reader.rs`）做到这一点，`tools/oracle/compare.py` 对
4000 条对象的 `(type,size)` 摘要与 DLL **逐字节一致**（digest `ddda8bb6ce3b5196`）。

### 3.3 对象基础头：16 字节 `"LOBJ"`

```c
typedef struct { DWORD mSignature;   // 0x4A424F4C
                 WORD  mHeaderSize;  // 32（普通对象）
                 WORD  mHeaderVersion; // 1
                 DWORD mObjectSize;  // 整条记录长度（含头）
                 DWORD mObjectType; } VBLObjectHeaderBase;
```

`func_10fe0` = “读并校验 16 字节基础头”：

1. `func_18f70`：若 `[+0x138]` 已置位，直接从 `[+0x128]` 拷 16 字节返回（容器处理器已经读好的内层头）；
2. 否则读 8 字节（sig+hdrSize+hdrVer）+ 8 字节（objSize+objType），校验 `"LOBJ"`；
3. `func_11340` 容器处理（见上）；
4. **类型降级**：若 `mObjectType == 0x56`（86 = `CAN_MESSAGE2`）且 `[+0x23C] != 0`（INI `SETTINGS/CANMessagesFormat_v1=1`），把返回的 type 改成 `1`（`CAN_MESSAGE`），兼容老程序；
5. 拷 16 字节给调用者。

> 读路径**不做类型白名单校验**：任何类型都原样交给调用者，长度由 `mObjectSize` 决定。因此 `BLReadObjectSecure` 的“Secure”指的是“调用者声明缓冲区大小”，不是“类型校验”。

### 3.4 对象步进：4 字节对齐（重要坑）

`BLSkipObject` → `func_e0f0`：

```asm
movzx eax, word [rdx+4]      ; mHeaderSize
cmp   dword [rdx+8], eax     ; mObjectSize < mHeaderSize ? → 失败
jb    fail
call  func_19010             ; 若 [+0x138] 置位：释放 [+0x128] 缓冲、清标志、直接返回成功
mov   eax, [rbx+0xC]         ; mObjectType
sub   eax, 6
cmp   eax, 0x72              ; 6..120 走跳转表
ja    generic
jmp   table[...]             ; 0xE155(特殊) / 0xE165(通用)
generic:  func_11310(obj, mObjectSize - 0x10)          ; 纯跳过
special:  func_11310(obj, mObjectSize - 0x10)
          func_11150(obj, (mObjectSize) & 3)           ; 再吞 0..3 字节对齐
```

- 跳转表在 `0xE198`（115 字节，索引 `type-6`），`0xE190` 是 2 个目标 RVA（`0xE155` 特殊 / `0xE165` 通用）。
- **27 个变长类型走“特殊”路径并补 4 字节对齐**：
  `6,7,8,9`(环境变量) `32,33`(MOST pkt) `65`(app text) `69,71,72` `76..81,83,84,85`(MOST) `90`(serial) `92`(event comment) `93`(wlan) `96`(global marker) `97`(afdx) `102`(eth rx error) `117` `120`(eth frame ex)。
- 记录实际长度 = `mObjectSize + (mObjectSize & 3)`（因为这些类型 `mObjectSize` 可能不是 4 的倍数）。
  实测：65 → 66，58 → 60，48 → 48。用这条规则遍历 `test.blf` 解压流：**1668 个对象、恰好消费 90084 字节、零失步**。
- 计数：`if (ok && mObjectType != 0x73) obj->mObjectsRead++` —— **type 115 不计入对象数**。

### 3.5 变长对象示例：环境变量（type 6/7/8/9）

`FUN_18000C6D0` 揭示了“磁盘结构 ≠ 内存结构”的典型做法：

```
磁盘（固定 40 字节）:  0x00 VBLObjectHeader(32) | 0x20 DWORD mNameLength | 0x24 DWORD mDataLength
                      紧随其后: name(nameLen) + data(dataLen) + 0..3 字节对齐填充
内存（sizeof = 56）:   0x00 VBLObjectHeader(32) | 0x20 mNameLength | 0x24 mDataLength
                      0x28 LPSTR mName | 0x30 LPBYTE mData      ← 两个 8 字节指针
```

读取流程：`read(+0x10, 0x20)` 拿到长度 → `FUN_18000BDA0` 按 `nameLen+1` / `dataLen+1` 各分配一块 →
分别读 name/data 并**补 `'\0'`** → `FUN_180011150(nameLen+dataLen)` 吞掉对齐填充。
因此 `mObjectSize = 40 + nameLen + dataLen`，其 `& 3` 正好等于 `(nameLen+dataLen) & 3`（40 ≡ 0 mod 4），
与 3.4 的统一公式自洽。这也是为什么 `BLFreeObject` 必须调用：这两个缓冲区由库分配。

---

## 4. 读取流水线（调用图）

```
BLPeekObject ──► func_194C0(obj,0)      ; 只清“消费”标志
              └► func_10FE0(obj,pBase)  ; 读 16B 基础头
                    ├─ func_18F70      ; 命中 [+0x128] 缓存
                    ├─ func_110A0      ; 读 n 字节（见下）
                    ├─ func_11340      ; 容器：解压 + 递归
                    └─ 0x56→0x01 降级

BLReadObjectSecure ─► func_194C0(obj,1)
                   └► func_18F90(obj,pBase,expectedSize)
                         memcpy(pBase, [+0x128], expectedSize)
                         if (mObjectSize < expectedSize) 尾部补 0
BLReadObject ────────► 同上，但 expectedSize = pBase->mObjectSize
BLSkipObject ────────► func_E0F0（见 3.4）
BLFreeObject ────────► func_C250（释放动态对象缓冲）
```

**关于 `[+0x138]`（Ghidra 复核后修正）**：它不是错误码，而是“**下一个对象已整块暂存**”标志。
`BLSeekTime` 在找到目标对象后，把该对象完整读进 `[+0x128]`（容量 `[+0x130]`，按 2 的幂扩容），
并把 `[+0x138]` 置 1、`mObjectsRead` 减 1 —— 于是后续 `BLPeekObject`（经 `func_18F70` 拷 16 字节头）
或 `BLReadObjectSecure`（经 `func_18F90` 拷全对象）直接命中暂存区，读完即清标志；
若调用者选择 `BLSkipObject`，`func_19010` 会释放该暂存并返回成功。因此 Seek 之后文件恰好“停在”目标对象上。

正常路径（`[+0x138]==0`）下，`BLReadObjectSecure` 走 `func_DD30(obj, pBase)`：按对象类型分派，
定长类型直接 `read(pBase+0x10, mObjectSize-0x10)`，变长类型调用专属读取器（分配内存、填指针）。

`func_110A0(obj, direct, buf, n)` 是读取总入口：

- `direct==0 && [+0xF0]` 存在 → `func_11180`（**走缓存**，可透明解压）
- 否则 → `func_110D0`（直接 `IStream::Read`）

`func_11180` 的缓冲策略（双 cache）：

```
loop until n:
  若 [+0x180] scratch 有数据 → 从 scratch 取
  否则若 [+0xF0] data cache 有数据 → 从 data cache 取
  否则 func_10F80 → func_10CB0(dataCache, IStream)   ; 读下一块
  若仍为空 → func_10F80 失败 → 结束
```

`func_10CB0(cache, stream)` 就是 `stream->Read(cache->buf, cache->capacity, &got)`（vtable+0x18），
`VDataCache` 布局：`+0x08 buf / +0x10 available / +0x14 capacity / +0x18 offset`。

### 4.1 实测行为（`test.blf`，只读）

```
BLCreateFile        → handle
BLGetFileStatistics → size=32 id=2 major=7 minor=5 build=158
                      fileSize=15184 uncSize=90260 objCount=1668 objRead=0
BLPeek/Skip 循环    → 1668 个对象，类型 {1:1000, 6:334, 8:334}
                      （第一个对象就是 type 1，size 48 —— 容器被完全隐藏）
再次取统计          → objRead = 1668
```

`BLReadObjectSecure` 的尺寸语义（实测，先 Peek 再 Read）：

| `expectedSize` | 结果 | 说明 |
|---|---|---|
| 32 | 成功 | 只拷 32 字节（基础头） |
| 48 | 成功 | 拷满整个 CAN 对象 |
| 64 | 成功 | 48 字节后 **补 16 字节 0**（实测 `00…` 覆盖了调用者的 `0xCC`） |
| 96 | 成功 | 补 48 字节 0 |

> 若 `pBase` 未由 `BLPeekObject` 填充就调用 `BLReadObjectSecure`，会走 `alloca(mObjectSize)` 分支（`0xB744`），`mObjectSize` 是垃圾值时会栈溢出（我误用 0xCC 填充缓冲区时复现）。示例 `bl.c` 的正确用法就是“Peek → 填结构 → ReadSecure”。

---

## 5. 写入流水线

`BLWriteObject` @ `0xBD30` → `func_F3E0`（979 字节）：

1. `func_14B90(obj, pBase)` 做**时间戳归一化**：若 `mObjectFlags & 1`（`BL_OBJ_FLAG_TIME_TEN_MICS`，10 µs 单位），把 `mObjectTimeStamp × 10000` 换成 ns，并更新 `[+0x2A8]` 记录的最大时间；`[+0x2A4]` 是计数/节流字段；
2. 按 `mObjectType - 6` 走 **123 项跳转表**（`0xF6C0` dword 表 + `0xF738` 字节索引，类型 6..128），分派到**每类型专属打包函数**（如 `0xE3E0`、`0xF100`、`0xEF60`），这些函数负责把变长字段（`mName`/`mData`/`mText`/`mPayLoad` 指针）拷进容器缓冲，并可能修正 `mObjectSize`（例：`add dword [rbx+8], -8`）；
3. 追加进内存容器缓冲；容器满或 `BLFlushFileBuffers` 时落盘。

**分派表实测解码**（`0xF6C0` 32 个 dword + `0xF738` 123 字节索引）：

| 索引 | 目标 | 类型 |
|---|---|---|
| 0 | `0xF437` | 6,7,8,9（环境变量：`mObjectSize -= 8` 后转 `0xE3E0`，把两个内存指针改写成两个长度 DWORD） |
| 1–6 | `0xF45F`…`0xF4AF` | 32, 33, 65, 69, 71, 72 |
| 7–24 | `0xF52B`…`0xF614` | 76–81, 83–85, 90, 92, 93, 96, 97, 102, 117, 118, 119（逐类型一个） |
| 25 | `0xF4BF` | 120, 121（EthernetFrameEx / Forwarded） |
| 26 | `0xF4DF` | 122, 123（EthernetErrorEx / Forwarded） |
| 27 | `0xF625` | 124（FunctionBus） |
| 28 | `0xF632` | 128（TriggerCondition） |
| **29** | **`0xF63F`** | **其余 89 个类型（含 10 容器、1 CAN、100/101 CAN FD）走通用路径** |

通用路径 `0xF63F` 就是“原样写”：

```c
func_10E10(obj, 0, pBase, pBase->mObjectSize);      // 整块写出
if (obj->[0x18C] & 1) stream->Commit(0);            // BL_WRITE_OPTION_IMMEDIATE_STREAM_COMMIT
if (type != 0x73) obj->mObjectCount++;              // type 115 不计数
if (mHeaderSize == 0x20 || mHeaderSize == 0x28) {   // VBLObjectHeader / Header2
    obj->[0x218] = pBase->mObjectFlags;  obj->[0x220] = pBase->mObjectTimeStamp;
}
```

所以写入侧只有 **34 个类型需要专门打包**（29 个函数），其余 89 个类型按 `mObjectSize` 原样落盘。
该表已与 REA 反编译的 `FUN_18000f3e0` switch（`ev_cd99900016727d580441585e1f5b37440d182e0cb75797a485996becc107f47d`）逐项对齐。

- 容器头模板在 `sub_199E6` 构造：`LOBJ / hdrSize=0x10 / ver=1 / objSize / type=0xA / method / reserved / uncSize / reserved`。
- 压缩：`sub_198E9` → `func_11610`（**deflateInit_ + deflate(Z_FINISH) + deflateEnd**，版本串 `"1.2.3"`，`deflateInit_` 默认 windowBits=15 → zlib 封装）。
- 压缩级别 0 时跳过压缩（`0x19924: test dl,dl; je raw`），容器 `method=0`。

Ghidra 反编译的容器落盘函数 `FUN_180019890`（对应 `BL_FLUSH_STREAM`）：

```c
level = obj->[0x65];                       // BLSetWriteOptions 存入的压缩级别
if (level == 0) { method = 0; payloadLen = cache->available(); payload = cache->buf; }
else { method = 2;
       deflate(scratch, scratchCap, cache->buf, cache->available(), level, Z_FINISH, &payloadLen); }

hdr = { 'LOBJ', hdrSize/ver = 0x00010010, objSize = payloadLen + 0x20, type = 10,
        method, reserved = 0, uncompressedSize = cache->available(), reserved = 0 };
write(&hdr, 0x20);
stream->Write(payload, payloadLen, 0);
if (payloadLen & 3) stream->Write(zeros, payloadLen & 3, 0);   // 4 字节对齐填充
obj->[0x198] += payloadLen + (payloadLen & 3);                 // 文件大小累计
```

注意 `uncompressedSize` 取的是**压缩前**缓存里的字节数，`objSize` 只含 `0x20 + 压缩后长度`，不含填充。
- `BLFlushFileBuffers(flags)` @ `0x15AB0`：
  - `flags & 1` → `func_19890` 冲刷当前容器；
  - `flags & 2` → `IStream::Commit`（vtable+0x40）。

**实测往返**（4 条 CAN 报文 + level 6 / 0）：生成 388 / 488 字节文件，容器结构与上文完全一致，`zlib.decompress` 得到 192 字节 = 4×48。

### 5.1 关闭时追加的对象：type 115 (0x73) = 序列化的时间索引

DLL 自己写的文件在 `BLCloseHandle` 后会多出 2 个容器：一个空容器（32 字节，`method=0, uncSize=0`），
一个只含 1 个 **type 115、56 字节** 对象的容器。`FUN_18001AB30` 揭示了它的用途：

```c
if (obj->[0x280] == 0) return true;          // StoreIndex 关闭 → 完全不写
hdr = { 'LOBJ', hdrSize/ver = 0x00010020, objSize = 0x38 + 24*n, type = 0x73,
        flags = obj->[0x218], timestamp = obj->[0x220] };
// +0x30: WORD 8 | WORD 0x18(条目大小) | DWORD mObjectsPerSegment
// +0x38: 索引向量 [+0x288] 的 24 字节条目原样拷贝（每 2000 字节自动切分新对象）
```

即 **type 115 就是把内存里的时间索引（`{QWORD timestamp, …}` × 24 字节）序列化进文件**，
仅在 `SETTINGS/StoreIndex=1`（**默认值就是 1**）时于关闭阶段写出。
读取端与之对应：`BLSkipObject` 不把它计入 `mObjectsRead`；打开文件时 `FUN_180016F20` 在
`header[0x08] >= 0x3D3268` 时扫描 type 0x73 对象，把 24 字节条目读回 `[+0x288]`，供 `BLSeekTime` 直接定位。

**实测布局（56 字节，n=0）**：

```
+0x00  LOBJ | hdrSize=0x20,ver=1 | objSize=0x38 | type=0x73
+0x10  mObjectFlags(4) | reserved(4)
+0x18  mObjectTimeStamp(8)
+0x20  ✗ 未初始化栈数据 16 字节（见下）
+0x30  WORD 8 | WORD 0x18(条目大小) | DWORD mObjectsPerSegment(=1000)
+0x38  24 字节索引条目 × n          (objSize = 0x38 + 24n)
```

### 5.1.1 写入侧时序与容量（第五轮补充）

**容器容量 = 131072（0x20000）字节未压缩负载**。`FUN_180010EC0` 的循环是
“能塞多少塞多少，塞满（free == 0）才冲刷”，因此**一条对象会被切断**（见 3.2.1）。
实测 4000 条 48 字节报文：容器 0 恰好 131072 字节（2730 条 + 第 2731 条的前 32 字节）。

**关闭时序**（`FUN_18001A910`，写模式）：

```
flush_stream()                 // 即使缓冲为空也写一个空容器
index_offset = 0
write_index_object()           // type 0x73 对象（StoreIndex 开启时，哪怕 0 条目也写）
flush_stream(); flush_file()   // 写索引容器
index_offset = 当前容器偏移
file_size / uncompressed / object_count / last_object_time 回写
write(header, 144) @ offset 0
```

`last_object_time = measurementStart + max(timestamp)`，按最后一条对象的 flags 换算成
100 ns 单位（10 µs → ×100，1 ns → ÷100）。

**索引条目生成规则**（`FUN_180014B90`，每条对象调用一次）：

```
max_ts = max(max_ts, 归一化(ts))
countdown -= 1
if countdown == 0 {
    push { ts: max_ts, 容器偏移: 当前容器偏移, 容器内偏移: 当前负载长度 }
    countdown = per_segment            // 初值 1000
    if entries > 1000 { per_segment *= 2; countdown = per_segment; 每隔一条删除一条 }
}
```

所以条目落在第 1001、2002、3003… 条对象之前（实测 3 条目偏移 48000 / 96048 / 13024，
时间戳 1001000 / 2002000 / 3003000），且 `per_segment` 会在条目超过 1000 时自适应翻倍。

### 5.1.2 缺陷：容器头 `+0x1C` 也是未初始化栈数据

容器头的 32 字节里 `+0x1C` 从未被赋值（`FUN_180019890` 的局部结构体在此处是填充），
写入的是栈上残留。实测同一进程内稳定（`0x1D`、`0xE4`、`0x28`），跨进程变化；
CANoe 自己写的文件此处为 0。

影响：文件不可复现，且每个容器泄露 4 字节进程内数据。Rust 实现写 0。

### 5.2 缺陷：type 115 会写入 16 字节未初始化栈数据

`FUN_18001AB30` 在栈上直接拼这个对象，只写 `+0x00..+0x1F` 与 `+0x30..+0x37`，
**`+0x20..+0x2F` 从未赋值**，随后整块 `0x38 + 24n` 字节写入文件。

实测（同一内容、`StoreIndex` 默认开启、压缩级别 0）：

| 场景 | `+0x20` 的 8 字节 | `+0x28` 的 8 字节 |
|---|---|---|
| 进程 A 内两次写 | `a0 e7 be dc ed 00 00 00` | `18 eb be dc ed 00 08 00` |
| 进程 B 内两次写 | `40 e7 7e 0d 8e 00 00 00` | `b8 ea 7e 0d 8e 00 08 00` |

- 同进程内完全一致，**跨进程必变**，且形如 ASLR 后的栈/堆地址 → 未初始化栈残留。
- 读取端（`FUN_180016F20`）只从 `+0x30` 起解析，**从不读这 16 字节**，所以不影响兼容性。
- 影响：每次关闭都会把 16 字节进程内地址写进 `.blf`（信息泄露面），并让文件内容**跨进程不可复现**
  （同进程内两次写出仍逐字节相同）。规避：`SETTINGS/StoreIndex=0`。

---

### 5.3 元数据（`BLWriteMetadata` / `BLEnumMetadata`，未文档化）

这两个导出**不在 `binlog.h` 里**，是从二进制逆出来的。

**写入**（`FUN_18001ACF0`）：没有专用对象类型，而是把负载切成 **≤ 0x800 字节**的块，
每块写成一个 **type 65（应用文本）** 对象，用普通 app-text 写路径不会碰的字段做标记：

```
+0x20  u32  2                                    元数据标记
+0x24  u32  (kind << 24) | 剩余总字节数（含本块）
+0x28  u32  本块长度
+0x2C  u32  0        ← DLL 此处是未初始化栈数据（第三处泄露）
+0x30  ...  块数据
```

`mObjectSize = 0x30 + 块长度`。实测 22 字节负载：

```
4c4f424a 20000100 46000000 41000000 00000000 00000000 00000000 00000000
02000000 16000007 16000000 f97f0000 "hello metadata payload" 00 00
```

2304 字节负载 → 两个对象：`(remaining=2304, n=2048)`、`(remaining=256, n=256)`。

**枚举**（`FUN_180015540`）：从对象流**起点**开始，遇到第一个**非 type 65** 对象就停止；
对每个 `+0x20 == 2` 的对象，把块累积到 `n == remaining` 时回调
`(data, len, kind, ctx)`。

**因此元数据必须写在所有其它对象之前**。写入侧也有同样的前置条件
（`[0x48] < [0x1a8]` 即"文本对象数 < 已写对象数"时直接返回 FALSE），
实测先写一条 CAN 报文再写元数据会失败。

## 6. 时间定位、索引与还原点

### 6.1 位置模型

“位置”就是一对：**容器文件偏移 + 该容器解压负载内偏移**。
`BLSetRestorePoint` 存它，`BLMoveToRestorePoint` 用它，`BLSeekTime` 也用它落点。
底层原语是 `FUN_180016570(obj, pos)`：`Seek(容器偏移)` → 重填数据缓存 → 触发容器解压 →
把 scratch 缓存的游标设为“容器内偏移”。

### 6.2 索引条目（24 字节）

索引对象（type `0x73`）在 `+0x30` 处有 8 字节固定尾巴，随后是 24 字节条目：

```
+0x30  WORD 8 | WORD 0x18(条目大小) | DWORD 每段对象数(实测 1000)
+0x38  u64 timestamp            ← 归一化后的时间戳（ns）
+0x40  u64 container_file_offset
+0x48  u32 offset_in_container
+0x4c  u32 0xFFFFFFFF            ← 未使用
```

实测（`dll_indexed.blf`，3 条目）：

```
(1001000, 144,   48000)   (2002000, 144,   96048)   (3003000, 13028, 13024)
```

### 6.3 定位算法（与 `BLSeekTime` 等价）

1. 若 `header[0x48] != 0`：读该容器 → 解压 → 找 type `0x73` 对象 → 取条目；
   选**最后一个 `timestamp < target` 的条目**作为起点（没有则从头开始）；
2. 从起点开始逐条对象扫描，取**第一条 `timestamp >= target`** 的对象；
3. 把该对象“暂存”（DLL 置 `[+0x138]`），下一次 Peek/Read 直接命中；若调用者 Skip，则丢弃。

时间戳归一化：`mObjectFlags & 1` → 值 × 10000（10 µs → ns）；`& 2` → 1 ns 无需缩放。
比较的是归一化后的值与原始 `target`（`target` 单位即 ns）。

无索引（如 CANoe `test.blf`）时第 1 步退化为从头顺序扫描；越过最后一条对象返回 `FALSE`。

进度回调：按 `1.0/mObjectCount` 计算比例，每 `callbackRate` 毫秒调一次，返回非 0 立即中止。

### 6.4 还原点（16 字节/条）

```
+0x00  u64 container_file_offset
+0x08  u32 offset_in_container
+0x0C  u32 padding
```

- `BLSetRestorePoint`：**仅在读模式且 `[+0x240] == 1`（刚 Read/Skip 过）时生效**，
  返回压入前的条目数；`FUN_180019390`
- `BLMoveToRestorePoint`：越界返回 `FALSE`；`FUN_180016690`
- `BLClearAllRestorePoints`：`end = begin`，清空向量；`FUN_180014430`

Rust 侧实现见 `BlfFile::position` / `seek_to_position` / `set_restore_point` /
`move_to_restore_point` / `clear_restore_points` / `seek_time`。

## 6.5 Provider options / 通知事件（未文档化，与文件格式无关）

- `BLGet/SetProviderOptionInt|Str|Var`（6 个导出，也不在 `binlog.h` 中）维护一个
  两级字符串键 `(provider, name) -> value` 的注册表，随后由 `binlog.dll` 施加到
  传输对象上；**不影响写入磁盘的字节**。Rust 侧建模为 `ProviderOptions`。
- `BLSetNotificationEvent(h, handle)` 把 Win32 事件句柄转交给 `[+8]` 子对象的
  vtable 槽 `+0x20`；Rust 侧没有句柄模型，改为"容器冲刷时触发回调"的钩子。

### 6.6 `binlog.dll` 读路径的缺陷（逐帧比对发现）

用 DLL 自己写的文件喂回 DLL，以下类型无法忠实还原：

| 类型 | 现象 |
|---|---|
| 102 | 载荷指针指向数据前 5 字节，返回的 payload 是错的 |
| 117, 120 | `BLSkipObject` 前进量错误 → 该对象之后 `BLPeekObject` 返回 FALSE，文件从该点起不可读 |
| 124, 128 | 变长长度字段被返回为 0（指针已重建，长度不再需要） |

另：`BLReadObjectSecure` 返回的是**内存结构**而不是磁盘记录——指针被重建、
`mObjectSize` 被改写成内存大小（磁盘大小 + `size_adjust`）。因此逐帧比对必须比
「语义内容」：定长字段 + 各变长 blob，而不是原始字节。

## 7. 其它实现细节

| 主题 | 观察 |
|---|---|
| 统计结构 | `[+0x190]` 起是 `VBLFileStatistics(32B)`/`Ex(136B)` 实体，首 DWORD 是大小；`BLGetFileStatistics*` 做 `memcpy(min(pStats->size, obj->size))` 并回写实际大小 → 支持结构版本演进 |
| INI 选项 | `GetPrivateProfileIntA("SETTINGS","CANMessagesFormat_v1", 默认 0)`、`("SETTINGS","StoreIndex", 默认 1)`，配置文件路径由 `GetModuleFileNameA` 推导（`func_15C20`）。**索引默认是开启的** |
| zlib | 静态链接 **1.2.3**（版本串 + `incorrect header check`/`unknown compression method`/`header crc mismatch` 错误表）。`inflateInit_`+`inflate(Z_FINISH)`+`inflateEnd` 一次性整块解压，不做流式 |
| 容器大小策略 | 初始缓冲 = `[+0xE8] + 0x1000`；scratch 容量不足时按容器 `uncompressedSize` 重建 |
| 回调 | `IBLCallback::OutputMessage` / `IBLCallback2::SignalEvent`（vtable 通过 `CComObject` 保存）；`BLSetNotificationEvent` 绑定事件句柄 |
| Provider 选项 | `IBLOption`/`VBLOptionInt|Str|Var` 一套独立对象族，与 BLF 解析无关（运行时参数注入） |
| 安全 | 无签名/CRC 校验；只有 `LOGG`/`LOBJ` 魔数、`mObjectSize >= mHeaderSize`、容器 `uncSize` 边界这几处检查。**不可信文件可构造 `mObjectSize` 触发 `alloca` 栈溢出**；写入侧另有 16 字节栈数据泄露（5.2） |

---

## 8. 未知项 / 未验证

1. ~~type 115 语义~~ → **已查明**：序列化时间索引（5.1）；其中 `+0x20..+0x2F` 已证实是**未初始化栈数据**（5.2 的缺陷）。
2. ~~文件头 `0x08` 字段~~ → **语义已查明**：索引能力门限，`>= 0x3D3268` 才重建 type 115 索引（3.1）。
   **仍未解**：`5`、`0x3D3268`、`0x3DF4F0` 这三个值的编码方式（既不像版本号，也不像时间戳）。
   `0x3D3268` 只是门限值，`0x3DF4F0` 是本 DLL 写入的常量。
3. `0x0E/0x0F` 是 major/minor 已由 `BLSetApplication` 与运行时统计双向确认，但 `0x0C` 的 `appID` 与 `0x24` 的 `appBuild` 之间空出的 `0x25..0x27` 保留字节用途未知。
4. 索引条目 24 字节中除时间戳外的字段（偏移/计数）只做了部分确认（`func_16570`/`sub_16F20`），未逐一验证。
5. 未测试：损坏文件、截断容器、`compressionMethod` 其它取值（代码把非 2 当未压缩）、type 86→1 降级的真实样本（`test.blf` 里没有 CAN FD 对象）。
5b. **压缩字节不可逐字节复现**：DLL 用 zlib 1.2.3，Rust 用 `flate2`/miniz_oxide，同一级别下
   压缩流字节不同（解压后内容相同，DLL 能正确读回）。level 0 则完全逐字节一致。
6. `BLWriteMetadata`/`BLEnumMetadata` 的元数据格式未展开分析（本报告聚焦 BLF 解析主路径）。

---

## 9. 复现脚本

全部工具已随 crate 一起迁移，位于 `D:\workspace\rust\blf\tools\`：

| 目录/文件 | 用途 |
|---|---|
| `src/` + `tests/` | Rust 实现与 golden 测试（本报告结论的可执行对照） |
| `tools/capstone/blf_analyze.py` | 用 `.pdata` 建函数表、全量反汇编、调用图/字符串/IAT 索引 |
| `tools/capstone/bdis.py` / `q.py` | 反汇编器与查询工具（`f`/`s`/`x`/`callers`/`callees`/`iat`） |
| `tools/capstone/rtti.py` / `vt.py` | RTTI → vtable → 类名还原 |
| `tools/capstone/imm.py` | 立即数/偏移扫描（用于定位魔数与跳转表） |
| `tools/ghidra/DumpAll.java` | Ghidra headless 全量反编译脚本 → `docs/analysis/all_funcs.txt` |
| `tools/ghidra/show.py` | 按 RVA 抽取单个函数伪代码 |
| `tools/oracle/probe.py` | ctypes 调 DLL：统计、遍历、对象类型 |
| `tools/oracle/probe_write.py` | ctypes 调 DLL：写往返（压缩级别 0/6） |
| `tools/oracle/probe_115.py` | type 115 未初始化区的跨进程比对 |
| `tools/oracle/walk.py` / `dec.py` / `ctrpad.py` | 容器解压、对象步进与填充规则验证 |
| `tools/oracle/secure.py` / `readback.py` | `BLReadObjectSecure` 尺寸语义、写后回读 |
| `docs/analysis/` | 反编译语料（`all_funcs.txt`）、手册文本、capstone 索引 |

---

## 10. Ghidra 反编译复核（第二轮）

### 10.1 环境与命令

```powershell
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot"
$env:GHIDRA_INSTALL_DIR = "D:\Program Files\ghidra\ghidra_12.2_PUBLIC"
analyzeHeadless.bat <proj> BLFProj -import binlog.dll `
    -scriptPath <gh> -postScript DumpAll.java <gh>\all_funcs.txt
```

结果：`functions=1634 imageBase=0x180000000`，导出脚本处理 **1519** 个函数，**0 失败**。

> 两个环境注意点（与 REA 集成相关）：
> 1. **REA 6.7.0 只接受 Ghidra 12.1.x**，`doctor` 对 12.2 报 `unsupported_version`，因此本次绕过 REA provider、直接用 headless + 自写脚本。
> 2. 运行中的 MCP 进程没有 `GHIDRA_INSTALL_DIR`（注册命令是 `cmd.exe /d /c npx -y rea-agents@6.7.0 mcp`，`registrationEnvironment: {}`），需要改注册环境并重启服务才会生效。
> 3. `analyzeHeadless.bat` 无法接受含空格+括号的路径（`CANoe\10.0 (x64)\…` 会被 cmd 拆断），故先把 DLL 复制到 `blf-re\target\binlog.dll` 再分析。

### 10.2 复核结论

**已证实（与第一轮一致）**：文件头 144 字节与字段映射、容器 32 字节头与方法/未压缩长度位置、`LOBJ` 16 字节头、
`func_11340` 的容器递归、27 个变长类型的跳转表、`mObjectSize & 3` 填充、type 0x73 不计入计数、
`BLReadObjectSecure` 的 `memcpy + 尾部补零`、统计结构按调用者 `size` 截断拷贝、zlib 1.2.3 的 `inflate/deflate` 调用方式。

**新发现/修正**：

1. **容器负载也有 4 字节填充**，且不计入 `mObjectSize`（3.2 节）。第一轮因 `test.blf` 的 `15008 & 3 == 0` 恰好未暴露。
2. **`[+0x138]` 是“已暂存对象”标志**，由 `BLSeekTime` 设置，供后续 Peek/Read 直接命中（4 节）。第一轮误判为“已消费”。
3. **环境变量对象磁盘结构**：固定 40 字节（两个长度 DWORD 取代内存里的两个指针）+ name + data + 填充，读取时分配并补 `'\0'`（3.5 节）。
4. **INI 默认值**：`StoreIndex` 默认 1（索引默认开启）、`CANMessagesFormat_v1` 默认 0。
5. 类名确认：句柄是 `ATL::CComObject<VBLFile>`，内部流是 `ATL::CComObject<VFileStream>`（`QueryInterface` 到 `+0x150`）。
6. 创建文件时写入的默认头：`headerVersion` 字段 = `0x003DF4F0`、`[0x0D]` = 6（默认压缩级别 6）。

### 10.3 后续（第四轮）已解决的项

- 文件头 `0x08`：确认为“索引能力门限”（3.1）。
- type 115 的 `+0x20`/`+0x28`：确认为未初始化栈数据（5.2）。
- 写入侧 123 项分派表：已全量解码并与反编译对齐（5 节）。

---

## 11. REA 规范 Evidence（第三轮，Ghidra 12.1.4）

### 11.1 环境

用户安装 `D:\Program Files\ghidra\ghidra_12.1.4_PUBLIC` 并写入用户级 `GHIDRA_INSTALL_DIR` 后，
`rea doctor` 全部通过：`provider=ghidra configured=True available=True version=12.1.4`，
java 为 `25.0.5.1 (JDK)`，native decompiler 与 `win32/x64` 匹配。

### 11.2 Evidence 记录

地址必须用 **VA**（image base `0x180000000` + RVA），传 RVA 会报
`No procedure exists at the requested address`。分析快照 `rea\binlog.snap.json` 可复用，单次约 48–52 s。

| 函数 | VA | Evidence ID | 覆盖 |
|---|---|---|---|
| 文件头解析/打开 | `0x180014730` | `ev_508823ff5f8efbd555c22a84f9a84785b908cd1ce3cb73473e17fd6c00d8f049` | 144B 头、INI 选项、流创建、字段→统计区 |
| 容器处理 | `0x180011340` | `ev_2c789be243704a6ae86ed7ca8cdf24b4309fae511ec42d8371b253c56f4b9683` | method 分派、inflate、负载 4B 对齐、递归 |
| 对象头读取 | `0x180010fe0` | `ev_c7d88bba6f8e88f360f5836303cda1c752bc3dfae3ba3411d77ecdca903a0a3f` | LOBJ 校验、容器递归、0x56→1 降级 |
| 对象跳过 | `0x18000e0f0` | `ev_714fd95df1791446d26d9ab27df852ae2d54338c8476c9d49e454de522ac969d` | 27 类型跳转表、对齐、type 0x73 不计数 |
| 时间定位 | `0x180018bf0` | `ev_2c906431a213651d7c2c7923d8b1eca557de97350728d95b85c992691a30e76c` | 索引扫描、暂存对象、进度回调 |
| 容器落盘 | `0x180019890` | `ev_5eea2a168e43956a95feeb3510f98c71fb6c1d845fa4fc9ece82e28152d9549b` | deflate、objSize=payload+0x20、填充写入 |
| 写入分派 | `0x18000f3e0` | `ev_cd99900016727d580441585e1f5b37440d182e0cb75797a485996becc107f47d` | 123 项 switch、每类型打包、计数/Commit |

**跨版本一致性**：REA/Ghidra 12.1.4 产出的 `FUN_180010fe0` 伪代码与第二轮 Ghidra 12.2 的
`gh\all_funcs.txt` **逐字符相同**，说明 12.1.4/12.2 在该目标上的反编译结果无差异。

### 11.3 MCP 侧已打通

在 `C:\Users\huibing\.dsh\cordis.patch.yml` 的 `rea-mcp` 项补上 `env` 后，**配置热重载即生效**（无需重启 DSH）：

```yaml
        env:
          GHIDRA_INSTALL_DIR: 'D:\Program Files\ghidra\ghidra_12.1.4_PUBLIC'
          JAVA_HOME: 'C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot'
```

验证：`binary_overview` 返回 `provider: rea-workflow` → 上游 `ghidra 12.1.4`，
`image_base=0x180000000`，`procedure_count=1634`，`string_count=843`
（`ev_5e8b290e985b2661068241a14193f53adaaff5c04fd7618cb52d92cdae3ed32b`）。

两点经验：
- MCP 工具地址同样要用 **VA**（`0x180000000 + RVA`），与 CLI 一致。
- `env` 值不会被 `KEY|PASSWORD|SECRET|TOKEN` 环境变量清洗规则丢弃，所以这两个变量能正常传入；
  `JAVA_HOME` 必需，因为 `GhidraInstallation.js` 用 `path.join(JAVA_HOME,"bin","java.exe")` 解析 java，
  否则回退到 PATH 上的 `java.exe`，而 MCP 子进程 PATH 里没有 JDK。