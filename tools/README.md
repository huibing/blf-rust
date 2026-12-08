# tools

分析工具，按用途分三类。**不是 crate 的一部分**，只在逆向/验证时需要。

| 目录 | 依赖 | 作用 |
|---|---|---|
| `oracle/` | Python 3 + `binlog.dll` | 把 DLL 当测试基准（oracle）用 ctypes 驱动 |
| `ghidra/` | Ghidra 12.1.x + JDK 21+ | 全量反编译，产出 `docs/analysis/all_funcs.txt` |
| `capstone/` | Python 3 + `pefile` + `capstone` | 无 Ghidra 时的轻量反汇编/索引/查询 |

## oracle/

这些脚本硬编码了两个路径，可用环境变量覆盖：

| 变量 | 默认值 |
|---|---|
| `BLF_DLL` | `C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll` |
| `BLF_SAMPLE` | 同目录树下的 `Demo\Logging\test.blf` |

| 脚本 | 用途 |
|---|---|
| `probe.py` | 打开/统计/遍历，打印对象类型直方图 |
| `probe_write.py` | 写 4 条 CAN 报文（级别 0 与 6），并自检容器结构 |
| `probe_115.py` | 同一内容写两次，比对 type 115 的未初始化 16 字节 |
| `secure.py` | `BLReadObjectSecure` 的 `expectedSize` 语义（截断/补零） |
| `readback.py` | 写后回读，校验统计与对象流 |
| `walk.py` / `dec.py` | 解压容器并按对齐规则走对象（验证填充公式） |
| `ctr.py` / `ctrpad.py` | 容器头与负载填充的字节级检查 |
| `writetab2.py` | 解码写入侧 123 项类型分派表 |

## ghidra/

```powershell
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot"
$env:GHIDRA_INSTALL_DIR = "D:\Program Files\ghidra\ghidra_12.1.4_PUBLIC"
analyzeHeadless.bat <proj> BLFProj -import <binlog.dll> `
    -scriptPath <this dir> -postScript DumpAll.java <out.txt>
```

注意：`analyzeHeadless.bat` 无法处理含空格+括号的路径，先把 DLL 复制到简单路径。

`show.py <rva> [...]` 从 dump 里按 RVA 抽取函数伪代码（RVA，非 VA）。

## capstone/

`blf_analyze.py` 生成 `index.json`（函数边界、调用图、字符串、IAT）；`q.py` 在其上查询：

```powershell
python q.py s "compress"      # 搜字符串
python q.py x 0x474c0         # 字符串交叉引用
python q.py callers 0x19390   # 调用者
python q.py f 0x14730         # 反汇编
```

`bdis.py` 是共享的反汇编/PE 辅助模块，其余脚本 `import bdis`。