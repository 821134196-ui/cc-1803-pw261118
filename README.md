# lab-05 仓门控制器交接逆向取证

对 `.task-inputs/lab-05.elf`（模拟两台仓门控制器的 Linux x86-64 程序）的动态取证与
三态还原。任务要求：从动态现场还原**成功 / 被拒绝 / 未结束**三种交接，收集与复查都要
给出每种状态的证据依据（不能只看最终箱号），证据 ≤ 48 KiB，三次独立运行不得串号。

## 结论（canonical 证据包 `evidence/lab05-evidence.json`，9348 B）

| 独立运行 | 档位 | 父侧箱号 / 子侧箱号（本 run 命名空间） | 退出码 父/子 | 还原状态 | 决定性依据 |
|---|---|---|---|---|---|
| `run1-normal` | normal（无参等同） | 558 / 864（不同） | 0 / 0 | **成功** | 双向 READ→CONFIRM 经两根管道载荷互相吻合（seq2–8），双侧 END（seq9/11），结束字 0 交换，双进程退出 0 |
| `run2-edge` | edge | 747 / 747（强制同号） | 0 / 0 | **被拒绝** | edge 强制 `b:=a`（0x40115b）；epoch=1 切换段子侧发出 `FAIL(8)`（`run2-edge#seq11`，0x4013ea），父侧却发出 epoch=1 `CONFIRM(2)`（seq14）——切换后再确认不对称 |
| `run3-early` | early | 923 / 689（不同） | 0 / **7** | **未结束** | 子侧完成 epoch0 确认后再无切换观测，读结束字 0（返回点 0x40123b）即 `_exit(7)`=LATE（`run3-early#seq15`，0x401244）；父侧独自走完 SWITCH/CONFIRM/END；父 waitpid 见状态 0x0700 低 7 位为 0，仍打印相同的 `trial ended` |

三档终端输出均只有 `trial ended\n`，终端文本与最终箱号均不足以区分状态；判定由动作序列、
管道载荷因果链与进程退出码驱动。完整依据、逐条引用（run + 记录 seq + tick 序号 + 地址）、
静态源码模型与每条 run 的完整时间线见 **[`REPORT.md`](REPORT.md)**
（同内容副本 `review/lab05-review.md`，结构化结果 `review/lab05-review.json`）。

## 复现

```bash
bash tools/run_pipeline.sh          # 采集三档 -> evidence/lab05-evidence.json -> 复查 -> REPORT.md
# 或分步：
python3 -I tools/lab05_collect.py --elf .task-inputs/lab-05.elf --out evidence/lab05-evidence.json
python3 -I tools/lab05_review.py  --evidence evidence/lab05-evidence.json
```

- 采集器 `tools/lab05_collect.py`：纯标准库（ctypes + ptrace），同时跟踪父/子进程，
  在 `publish_tick`（0x401620）断点读取 `current`（0x404080）24 字节观测，在
  `transfer`（0x4015a0）断点抓取全部 4 字节管道载荷与读返回点，并记录 fork/exit。
- 复查器 `tools/lab05_review.py`：严格按 `run_id` 命名空间分析，引用全部限定本 run；
  信号驱动判定（已用删除 FAIL、篡改管道载荷的变异测试验证：证据改变时结论随之改变或判
  indeterminate 并以退出码 4 失败）。
- 已用三轮独立采集验证可重复性：每次三档的随机箱号均不同（如 364/791、766=766、645/486
  与 254/220、140=140、785/630），但三态判定稳定不变，无跨 run 串号。
- 另有独立 gdb Python 探针 `tools/probe_gdb.py` 交叉印证观测序列。

## 目录

```
.task-inputs/          任务附件（不可信输入，只读；脚本不在此目录运行）
tools/lab05_collect.py  ptrace 采集器
tools/lab05_review.py   证据复查器（生成 JSON + 中文报告）
tools/run_pipeline.sh   一键流水线
tools/probe_gdb.py      gdb 交叉验证探针
evidence/lab05-evidence.json   证据包（<=48 KiB，3 个隔离 run）
review/lab05-review.json       结构化复查结论
review/lab05-review.md         复查报告（与根 REPORT.md 同内容）
REPORT.md                      交付报告（结论 + 依据 + 静态模型 + 时间线）
```
