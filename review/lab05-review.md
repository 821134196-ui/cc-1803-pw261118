# lab-05 仓门控制器交接现场 — 复查报告

- 证据包：`evidence/lab05-evidence.json`（9348 B，上限 49152 B = 48 KiB）
- 证据 schema：`lab05-evidence/1`；采集器：`tools/lab05_collect.py (stdlib ctypes ptrace)`
- 运行次数：3（normal / edge / early 各一次独立运行，每次 getrandom 现场独立、pid 独立、run_id 独立）
- 判定方法：ptrace 断点采集 `publish_tick` 处的 `observation current` 六字段与 `transfer()` 管道 4 字节载荷、进程退出码；复查仅在各 run 命名空间内还原因果链，**不跨 run 拼接箱号**。

## 一、结论总表

| 独立运行 | 档位 | 父侧箱号(本run) | 子侧箱号(本run) | 同号? | 退出码(父/子) | 还原状态 | 与档位设计核对 |
|---|---|---|---|---|---|---|---|
| `run1-normal` | `normal` | 558 | 864 | 否 | 0/0 | **成功交接** (`success`) | 一致 ✅ |
| `run2-edge` | `edge` | 747 | 747 | 是 | 0/0 | **被拒绝交接** (`rejected`) | 一致 ✅ |
| `run3-early` | `early` | 923 | 689 | 否 | 0/7 | **未结束交接** (`unfinished`) | 一致 ✅ |

> 三次运行的终端摘要完全相同（均为 `trial ended`），且早期档子进程退出码 7 在父进程 waitpid 看来仍是“正常退出”；因此终端文本与最终箱号都不能作为状态依据。

## 二、静态还原：`lab-05.elf` 的程序模型与三档分叉

对附件的 DWARF5 调试信息与反汇编（GCC 14.2.0 `-g -O2`，源文件 `lab-fixture.c`，非 PIE EXEC，基址 0x400000）还原出的现场模型如下，动态采集的每条记录都与这些锚点一一对应：

| 构件 | 地址 / 源行 | 作用 |
|---|---|---|
| `struct observation`（24 B，6×u32） | `current@0x404080`，lab-fixture.c:11 | 字段序 station(+0)、phase(+4)、local_id(+8)、run_epoch(+12)、action(+16)、sample(+20) |
| `emit(...)` | `0x401630`，源行 18–20 | 把六字段写入 `current`，尾跳 `publish_tick` |
| `publish_tick()` | `0x401620`，源行 14–16 | 空钩子（仅 `ret`），稳定的观测断点；命中时 24 字节结构已写好 |
| `transfer(fd,*v,writing)` | `0x4015a0`，源行 23–27 | 每次精确收发 4 字节，EINTR 重试，失败 `_exit(30)` |
| `main` 档位解析 | `0x4010e0`，源行 29–35 | 无参→normal(mode=0)；`edge`→1（0x40127d）；`early`→2（0x401273）；`normal`→0（0x40110e） |
| 箱号生成 | `0x401110–0x401170`，源行 36–38 | 两次 `getrandom` 各 4 字节，`%900+100` 映射到 100–999：父侧 `a`@[rsp+0]（station 1）、子侧 `b`@[rsp+4]（station 2）；**edge 在 0x40115b 强制 `b:=a`** |
| 两根 4 字节管道 + fork | `0x401174–0x401196`，源行 39–40 | wire 父→子（父持 fd4 写 / 子持 fd3 读）；ack 子→父（子持 fd6 写 / 父持 fd5 读）；fork 出子控制器 |
| 初始双向交接 | `0x4011c3–0x401317`，源行 43–54 | 父 READ(a)→wire 写 a；子 wire 读 a（返回点 `0x4011d7`）→READ(b)→CONFIRM(a)→ack 写 b；父 ack 读 b（返回点 `0x4012fb`）→CONFIRM(b) |
| 档位分叉 | `0x401216 / 0x40131c`，源行 56 起 | `switch(mode)`：normal 走双侧 END；edge 走 epoch=1 切换段并按 r12 标志分 FAIL/CONFIRM；early 子侧直接 `_exit(7)` |
| 相同终端摘要 | 字符串 `"trial ended"@0x402016`，`puts`@`0x401387`，源行 76 | 父 `waitpid` 仅以 `status & 0x7f == 0` 判正常（源行 75），子 `_exit(7)` 的状态 0x0700 也满足，故三档打印完全相同 |

三档的静态分叉与动态判定的对应关系：

- **normal（mode=0）**：子在源行 68 发 `END(station=2,phase=5,epoch=0)`，读结束同步 0（调用 `0x40142c`，返回点 `0x401431`）后 `_exit(0)`；父发 `END(station=1,…)`、写 0、waitpid、打印摘要、退出 0 → 动态证据呈现完整双向闭环 = **成功**。
- **edge（mode=1）**：`b:=a` 使两台控制器在切换附近持有同一箱号；epoch=1 切换段中 SWITCH 的 station 字段按 `3-本侧标签` 写为对端门号（子发 station=1、父发 station=2，源行 57–61）；子侧分支标志 r12=0，在 `0x4013ea` 发 **FAIL(8)**（源行 62），父侧 r12=1 在 `0x40144a` 发 epoch=1 **CONFIRM(2)**——同号现场下切换后只有一边再次确认 → **被拒绝**。
- **early（mode=2）**：子完成初始确认后，在 `0x401236` 读结束同步 0（返回点 `0x40123b`），随即 `mov r13d,7; _exit@plt`（`0x40123b–0x401244`，源行 69–72）以 **LATE(7)** 离场，从未进入 SWITCH 段；父独自完成 epoch=1 的 SWITCH/CONFIRM/END 并写 0 唤醒子读，随后仍打印相同摘要 → **未结束**。

## 三、成功交接 — `run1-normal`（档位 `normal`）

本 run 箱号命名空间：父侧 station=1 本地箱号 **558**；子侧 station=2 本地箱号 **864**；切换附近同号：**否**。

**判定依据（每条均可按引用回查证据记录）：**

1. 初始交接双向闭环：父侧(station 1) READ 自有箱号 558 并经 wire 发给子侧；子侧(station 2) READ 自有箱号 864；两侧 CONFIRM 的样本分别等于对端 READ 箱号（子确认 558、父确认 864）
   - 证据 `run1-normal#seq2` (tick#1, pid=775)：station=1 phase=0 epoch=0 action=1(READ) sample=558 — 父 READ 本地号
   - 证据 `run1-normal#seq5` (tick#2, pid=776)：station=2 phase=0 epoch=0 action=1(READ) sample=864 — 子 READ 本地号
   - 证据 `run1-normal#seq6` (tick#3, pid=776)：station=2 phase=1 epoch=0 action=2(CONFIRM) sample=558 — 子 CONFIRM 收到的父号
   - 证据 `run1-normal#seq10` (tick#5, pid=775)：station=1 phase=1 epoch=0 action=2(CONFIRM) sample=864 — 父 CONFIRM 收到的子号
   - 证据 `run1-normal#seq3` (xfer#1, pid=775)：管道 write fd=4 value=558 (0000022e)
   - 证据 `run1-normal#seq4` (xfer#2, pid=776)：管道 read fd=3 value=558 (0000022e) 返回点 0x4011d7
   - 证据 `run1-normal#seq7` (xfer#3, pid=776)：管道 write fd=6 value=864 (00000360)
   - 证据 `run1-normal#seq8` (xfer#4, pid=775)：管道 read fd=5 value=864 (00000360) 返回点 0x4012fb
2. 两侧都发出 END(9) 结束观测，父、子进程退出码均为 0，结束同步字 0 双向可读，交接完整收口
   - 证据 `run1-normal#seq9` (tick#4, pid=776)：station=2 phase=5 epoch=0 action=9(END) sample=0
   - 证据 `run1-normal#seq11` (tick#6, pid=775)：station=1 phase=5 epoch=0 action=9(END) sample=0
   - 证据 `run1-normal#seq12` (xfer#5, pid=775)：管道 write fd=4 value=0 (00000000)
   - 证据 `run1-normal#seq13` (xfer#6, pid=776)：管道 read fd=3 value=0 (00000000) 返回点 0x401431
   - 证据 `run1-normal#seq14` (proc, pid=776)：exit exit_code=0
   - 证据 `run1-normal#seq15` (proc, pid=775)：exit exit_code=0
3. 本 run 两台控制器持有的箱号不同（558 ≠ 864）且无 FAIL/LATE；成功依据是完整的互相确认链与双侧收口，而非某个最终箱号
   - 证据 `run1-normal#seq2` (tick#1, pid=775)：station=1 phase=0 epoch=0 action=1(READ) sample=558
   - 证据 `run1-normal#seq5` (tick#2, pid=776)：station=2 phase=0 epoch=0 action=1(READ) sample=864

<details><summary>本 run 完整动态时间线（采集顺序）</summary>

| seq | 角色 | 事件 |
|---|---|---|
| 1 | 父 | fork 出子控制器 pid=776 |
| 2 | 父/1号门进程 | 父/1号门进程 tick#1 station=1 phase=0 epoch=0 action=1(READ) sample=558 |
| 3 | 父 | 父 管道write fd=4 4字节值=558 (0000022e) |
| 4 | 子 | 子 管道read fd=3 4字节值=558 (0000022e) 返回点=0x4011d7 |
| 5 | 子/2号门进程 | 子/2号门进程 tick#2 station=2 phase=0 epoch=0 action=1(READ) sample=864 |
| 6 | 子/2号门进程 | 子/2号门进程 tick#3 station=2 phase=1 epoch=0 action=2(CONFIRM) sample=558 |
| 7 | 子 | 子 管道write fd=6 4字节值=864 (00000360) |
| 8 | 父 | 父 管道read fd=5 4字节值=864 (00000360) 返回点=0x4012fb |
| 9 | 子/2号门进程 | 子/2号门进程 tick#4 station=2 phase=5 epoch=0 action=9(END) sample=0 |
| 10 | 父/1号门进程 | 父/1号门进程 tick#5 station=1 phase=1 epoch=0 action=2(CONFIRM) sample=864 |
| 11 | 父/1号门进程 | 父/1号门进程 tick#6 station=1 phase=5 epoch=0 action=9(END) sample=0 |
| 12 | 父 | 父 管道write fd=4 4字节值=0 (00000000) |
| 13 | 子 | 子 管道read fd=3 4字节值=0 (00000000) 返回点=0x401431 |
| 14 | 子 | 进程退出 code=0 signal=None |
| 15 | 父 | 进程退出 code=0 signal=None |

</details>

## 四、被拒绝交接 — `run2-edge`（档位 `edge`）

本 run 箱号命名空间：父侧 station=1 本地箱号 **747**；子侧 station=2 本地箱号 **747**；切换附近同号：**是**。

**判定依据（每条均可按引用回查证据记录）：**

1. 切换阶段出现 action=FAIL(8) 观测，交接被一侧控制器明确拒绝
   - 证据 `run2-edge#seq11` (tick#6, pid=778)：station=1 phase=3 epoch=1 action=8(FAIL) sample=747 — FAIL 是枚举中唯一的拒绝信号
2. 两台控制器在切换附近持有同一箱号 747：父侧 READ 与子侧 READ 样本相同，且管道四个方向的载荷全部为 747
   - 证据 `run2-edge#seq2` (tick#1, pid=777)：station=1 phase=0 epoch=0 action=1(READ) sample=747 — 父侧/1号门首次 READ 本地箱号
   - 证据 `run2-edge#seq5` (tick#2, pid=778)：station=2 phase=0 epoch=0 action=1(READ) sample=747 — 子侧/2号门首次 READ 本地箱号
   - 证据 `run2-edge#seq3` (xfer#1, pid=777)：管道 write fd=4 value=747 (000002eb) — 父→子 wire 载荷
   - 证据 `run2-edge#seq4` (xfer#2, pid=778)：管道 read fd=3 value=747 (000002eb) 返回点 0x4011d7 — 子侧读 wire 载荷
   - 证据 `run2-edge#seq7` (xfer#3, pid=778)：管道 write fd=6 value=747 (000002eb) — 子→父 ack 载荷
   - 证据 `run2-edge#seq8` (xfer#4, pid=777)：管道 read fd=5 value=747 (000002eb) 返回点 0x4012fb — 父侧读 ack 载荷
3. 切换后再次确认不对称：一侧在 epoch=1 发出 CONFIRM，另一侧发出 FAIL——同号现场下只有一边能/愿意再次确认
   - 证据 `run2-edge#seq14` (tick#9, pid=777)：station=2 phase=3 epoch=1 action=2(CONFIRM) sample=747 — epoch=1 再次 CONFIRM
   - 证据 `run2-edge#seq11` (tick#6, pid=778)：station=1 phase=3 epoch=1 action=8(FAIL) sample=747 — epoch=1 FAIL
   - 证据 `run2-edge#seq9` (tick#4, pid=778)：station=1 phase=2 epoch=1 action=5(SWITCH) sample=747 — SWITCH
   - 证据 `run2-edge#seq12` (tick#7, pid=777)：station=2 phase=2 epoch=1 action=5(SWITCH) sample=747 — SWITCH
4. 终端摘要仍为 'trial ended' 且两进程退出码均为 0，仅凭终端/最终箱号会误判为成功；结论来自动作流而非箱号
   - 证据 `run2-edge#seq18` (proc, pid=778)：exit exit_code=0
   - 证据 `run2-edge#seq19` (proc, pid=777)：exit exit_code=0

<details><summary>本 run 完整动态时间线（采集顺序）</summary>

| seq | 角色 | 事件 |
|---|---|---|
| 1 | 父 | fork 出子控制器 pid=778 |
| 2 | 父/1号门进程 | 父/1号门进程 tick#1 station=1 phase=0 epoch=0 action=1(READ) sample=747 |
| 3 | 父 | 父 管道write fd=4 4字节值=747 (000002eb) |
| 4 | 子 | 子 管道read fd=3 4字节值=747 (000002eb) 返回点=0x4011d7 |
| 5 | 子/2号门进程 | 子/2号门进程 tick#2 station=2 phase=0 epoch=0 action=1(READ) sample=747 |
| 6 | 子/2号门进程 | 子/2号门进程 tick#3 station=2 phase=1 epoch=0 action=2(CONFIRM) sample=747 |
| 7 | 子 | 子 管道write fd=6 4字节值=747 (000002eb) |
| 8 | 父 | 父 管道read fd=5 4字节值=747 (000002eb) 返回点=0x4012fb |
| 9 | 子/2号门进程 | 子/2号门进程 tick#4 station=1 phase=2 epoch=1 action=5(SWITCH) sample=747 |
| 10 | 父/1号门进程 | 父/1号门进程 tick#5 station=1 phase=1 epoch=0 action=2(CONFIRM) sample=747 |
| 11 | 子/2号门进程 | 子/2号门进程 tick#6 station=1 phase=3 epoch=1 action=8(FAIL) sample=747 |
| 12 | 父/1号门进程 | 父/1号门进程 tick#7 station=2 phase=2 epoch=1 action=5(SWITCH) sample=747 |
| 13 | 子/2号门进程 | 子/2号门进程 tick#8 station=2 phase=5 epoch=1 action=9(END) sample=0 |
| 14 | 父/1号门进程 | 父/1号门进程 tick#9 station=2 phase=3 epoch=1 action=2(CONFIRM) sample=747 |
| 15 | 父/1号门进程 | 父/1号门进程 tick#10 station=1 phase=5 epoch=1 action=9(END) sample=0 |
| 16 | 父 | 父 管道write fd=4 4字节值=0 (00000000) |
| 17 | 子 | 子 管道read fd=3 4字节值=0 (00000000) 返回点=0x40149c |
| 18 | 子 | 进程退出 code=0 signal=None |
| 19 | 父 | 进程退出 code=0 signal=None |

</details>

## 五、未结束交接 — `run3-early`（档位 `early`）

本 run 箱号命名空间：父侧 station=1 本地箱号 **923**；子侧 station=2 本地箱号 **689**；切换附近同号：**否**。

**判定依据（每条均可按引用回查证据记录）：**

1. 子控制器（2号门）在 epoch=0 互相确认之后再无任何切换阶段观测，其最后一条记录是 epoch=0 的 CONFIRM；切换(SWITCH)、epoch=1 CONFIRM 与 END 全部只由父侧独自发出
   - 证据 `run3-early#seq6` (tick#3, pid=780)：station=2 phase=1 epoch=0 action=2(CONFIRM) sample=923 — 子侧最后一条观测
   - 证据 `run3-early#seq10` (tick#5, pid=779)：station=2 phase=2 epoch=1 action=5(SWITCH) sample=689 — 父侧独自完成的切换阶段
   - 证据 `run3-early#seq11` (tick#6, pid=779)：station=2 phase=3 epoch=1 action=2(CONFIRM) sample=689 — 父侧独自完成的切换阶段
   - 证据 `run3-early#seq12` (tick#7, pid=779)：station=1 phase=5 epoch=1 action=9(END) sample=0 — 父侧独自完成的切换阶段
2. 子控制器退出码为 7，正好等于动作枚举 LATE(7)——提前离场、交接停在切换中途（未结束）
   - 证据 `run3-early#seq15` (proc, pid=780)：exit exit_code=7
3. 管道侧证：子侧在初始交换后还读取了父侧的结束同步字 0；父侧 waitpid 仅按状态低 7 位判正常（子 _exit(7) 的状态 0x0700 同样满足），所以终端仍打印与其它档位相同的摘要
   - 证据 `run3-early#seq14` (xfer#6, pid=780)：管道 read fd=3 value=0 (00000000) 返回点 0x40123b — early 分支在切换前的第二次阻塞读，随后即以 LATE(7) 退出
   - 证据 `run3-early#seq13` (xfer#5, pid=779)：管道 write fd=4 value=0 (00000000) — 父侧发出的结束同步 0
4. 本 run 两箱号不同（父 923 / 子 689），问题不在同号冲突，而在一侧未参与切换；不能用最终箱号判断
   - 证据 `run3-early#seq2` (tick#1, pid=779)：station=1 phase=0 epoch=0 action=1(READ) sample=923
   - 证据 `run3-early#seq5` (tick#2, pid=780)：station=2 phase=0 epoch=0 action=1(READ) sample=689

<details><summary>本 run 完整动态时间线（采集顺序）</summary>

| seq | 角色 | 事件 |
|---|---|---|
| 1 | 父 | fork 出子控制器 pid=780 |
| 2 | 父/1号门进程 | 父/1号门进程 tick#1 station=1 phase=0 epoch=0 action=1(READ) sample=923 |
| 3 | 父 | 父 管道write fd=4 4字节值=923 (0000039b) |
| 4 | 子 | 子 管道read fd=3 4字节值=923 (0000039b) 返回点=0x4011d7 |
| 5 | 子/2号门进程 | 子/2号门进程 tick#2 station=2 phase=0 epoch=0 action=1(READ) sample=689 |
| 6 | 子/2号门进程 | 子/2号门进程 tick#3 station=2 phase=1 epoch=0 action=2(CONFIRM) sample=923 |
| 7 | 子 | 子 管道write fd=6 4字节值=689 (000002b1) |
| 8 | 父 | 父 管道read fd=5 4字节值=689 (000002b1) 返回点=0x4012fb |
| 9 | 父/1号门进程 | 父/1号门进程 tick#4 station=1 phase=1 epoch=0 action=2(CONFIRM) sample=689 |
| 10 | 父/1号门进程 | 父/1号门进程 tick#5 station=2 phase=2 epoch=1 action=5(SWITCH) sample=689 |
| 11 | 父/1号门进程 | 父/1号门进程 tick#6 station=2 phase=3 epoch=1 action=2(CONFIRM) sample=689 |
| 12 | 父/1号门进程 | 父/1号门进程 tick#7 station=1 phase=5 epoch=1 action=9(END) sample=0 |
| 13 | 父 | 父 管道write fd=4 4字节值=0 (00000000) |
| 14 | 子 | 子 管道read fd=3 4字节值=0 (00000000) 返回点=0x40123b |
| 15 | 子 | 进程退出 code=7 signal=None |
| 16 | 父 | 进程退出 code=0 signal=None |

</details>

## 六、防串号与证据完整性核对

- run_id 唯一：True（['run1-normal', 'run2-edge', 'run3-early']）
- 三次运行根进程 pid 互不相同：True（[775, 777, 779]）
- 每 run 采集 nonce 独立：True
- 复查代码 `analyze_run(run)` 只读取该 run 对象内的 records；箱号相等性判断只发生在同一 run 的父/子两个 READ 之间，不存在跨 run 的箱号去重、关联或拼接。
- 证据文件 9348 B ≤ 49152 B：True
- 三个档位的信号判定与档位设计意图全部一致：normal→success, edge→rejected, early→unfinished

## 七、复现方式与交付物清单

```bash
# 1) 采集三次独立运行（normal/edge/early），生成 <=48KiB 证据包
python3 -I tools/lab05_collect.py \
  --elf .task-inputs/lab-05.elf \
  --out evidence/lab05-evidence.json
# 2) 复查证据并生成本报告与 review/lab05-review.json
python3 -I tools/lab05_review.py \
  --evidence evidence/lab05-evidence.json
# 或一键：bash tools/run_pipeline.sh
```

| 路径 | 说明 |
|---|---|
| `.task-inputs/lab-05.elf`、`.task-inputs/modes-05.txt` | 任务附件（不可信输入，只读；脚本目录与它分离，路径作参数传入） |
| `tools/lab05_collect.py` | 纯标准库 ctypes+ptrace 采集器：同时跟踪父/子进程，断点采集 `current` 观测、管道载荷与 fork/exit |
| `tools/lab05_review.py` | 复查器：按 run 命名空间做信号驱动判定，输出 `review/lab05-review.json` 与本报告 |
| `tools/run_pipeline.sh` | 采集+复查一键流水线 |
| `tools/probe_gdb.py` / `tools/probe.gdb` | 独立的 gdb Python 交叉验证探针（与 ptrace 采集结果互相印证） |
| `evidence/lab05-evidence.json` | canonical 证据包：9348 B / 49152 B，3 个独立 run 的全部记录 |
| `review/lab05-review.json` | 结构化复查结论（每状态的判定、checks、带 seq 引用的 basis、时间线） |
| `review/lab05-review.md` / `REPORT.md` | 本中文复查报告的两份同内容副本（分别位于 review/ 与仓库根） |

动作枚举（DWARF/反汇编一致）：READ=1、CONFIRM=2、RECONNECT=3、RESET=4、SWITCH=5、WITHDRAW=6、LATE=7、FAIL=8、END=9。
