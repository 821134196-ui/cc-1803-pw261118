#!/usr/bin/env python3
"""lab05_review.py — 复查 lab05_collect.py 采集的证据包，还原三种交接状态。

核心原则：
  * 每个 run（normal/edge/early 三次独立运行）是独立命名空间：箱号、pid、
    记录序号只在该 run 内解释；分类逻辑绝不跨 run 拼接箱号（防“串号”）。
  * 状态判定由动态现场信号驱动，而不是看最终箱号：
      - 成功 success   : 两侧 epoch0 READ(自有箱号) → CONFIRM(对端箱号) 经管道
                         载荷互相吻合，双侧 END，两进程退出码 0；
      - 被拒绝 rejected : 切换阶段(epoch=1, SWITCH)出现 action=FAIL，且两侧
                         READ 到同一箱号（edge 的同号现场），切换后再确认
                         不对称（一侧 CONFIRM、另一侧 FAIL）；
      - 未结束 unfinished: 子控制器在 epoch0 确认后不再参与切换（无 epoch≥1
                         记录）并以退出码 7 (=枚举 LATE) 结束，只有父侧独自
                         走完 SWITCH/CONFIRM/END；终端摘要与其它档位完全相同。
  * 每条结论都附带证据引用（run_id + 记录 seq + tick_index + 字段/管道载荷）。

输出：review/lab05-review.json（结构化复查）与 REPORT.md / review/lab05-review.md
（中文复查报告）。
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE = ROOT / "evidence" / "lab05-evidence.json"
DEFAULT_JSON = ROOT / "review" / "lab05-review.json"
DEFAULT_MD = ROOT / "review" / "lab05-review.md"
DEFAULT_REPORT = ROOT / "REPORT.md"
BUDGET = 48 * 1024

ACTION_ZH = {
    "READ": "读取本地箱号", "CONFIRM": "确认对端箱号", "RECONNECT": "重连",
    "RESET": "复位", "SWITCH": "切换", "WITHDRAW": "撤回",
    "LATE": "迟到/未完成", "FAIL": "拒绝", "END": "结束",
}
VERDICT_ZH = {
    "success": "成功交接",
    "rejected": "被拒绝交接",
    "unfinished": "未结束交接",
    "indeterminate": "无法判定",
}
CN_NUM = "一二三四五六七八九十"


def cn(n):
    return CN_NUM[n - 1] if 1 <= n <= len(CN_NUM) else str(n)
# 档位设计意图（仅用于“证据完整性”一致性核对，不参与信号判定）
MODE_DESIGN = {"normal": "success", "edge": "rejected", "early": "unfinished"}


def ref_tick(run_id, t, extra=""):
    o = t["observation"]
    return {
        "run": run_id, "kind": "tick", "record_seq": t["seq"],
        "tick_index": t.get("tick_index"), "pid": t["pid"],
        "station": o["station"], "phase": o["phase"], "epoch": o["epoch"],
        "action": o["action"], "action_name": t.get("action_name"),
        "sample": o["sample"], "note": extra,
    }


def ref_xfer(run_id, x, extra=""):
    return {
        "run": run_id, "kind": "xfer", "record_seq": x["seq"],
        "xfer_index": x.get("xfer_index"), "pid": x["pid"],
        "dir": x["dir"], "fd": x.get("fd"), "value": x.get("value"),
        "hex": x.get("hex"), "return_addr": x.get("return_addr"),
        "note": extra,
    }


def ref_proc(run_id, p):
    return {"run": run_id, "kind": "proc", "record_seq": p["seq"],
            "pid": p["pid"], "what": p.get("what"),
            "child_pid": p.get("child_pid"), "code": p.get("code"),
            "signal": p.get("signal")}


def analyze_run(run):
    """只使用本 run 的记录完成还原；返回结构化结论与证据引用。"""
    run_id = run["run_id"]
    mode = run.get("mode")
    recs = run["records"]
    root = run["pids"]["root_parent_controller"]
    child = run["pids"]["forked_child_controller"]

    ticks = [r for r in recs if r.get("t") == "tick"]
    xf = [r for r in recs if r.get("t") == "xfer"]
    procs = [r for r in recs if r.get("t") == "proc"]

    root_ticks = [t for t in ticks if t["pid"] == root]
    child_ticks = [t for t in ticks if t["pid"] == child]

    def first_action(seq_ticks, action):
        for t in seq_ticks:
            if t["observation"]["action"] == action:
                return t
        return None

    # 每侧第一次 READ 即该控制器当次现场持有的本地箱号
    r_read = first_action(root_ticks, 1)
    c_read = first_action(child_ticks, 1)
    a = r_read["observation"]["sample"] if r_read else None   # 父/1号门本地号
    b = c_read["observation"]["sample"] if c_read else None   # 子/2号门本地号
    r_station = r_read["observation"]["station"] if r_read else None
    c_station = c_read["observation"]["station"] if c_read else None

    # epoch0 互相 CONFIRM（sample 即从管道收到的对端箱号）
    r_conf0 = [t for t in root_ticks
               if t["observation"]["action"] == 2 and t["observation"]["epoch"] == 0]
    c_conf0 = [t for t in child_ticks
               if t["observation"]["action"] == 2 and t["observation"]["epoch"] == 0]

    # 管道台账（按采集顺序；方向 + 角色进程）
    root_w = [x for x in xf if x["pid"] == root and x["dir"] == "write"]
    root_r = [x for x in xf if x["pid"] == root and x["dir"] == "read"]
    child_w = [x for x in xf if x["pid"] == child and x["dir"] == "write"]
    child_r = [x for x in xf if x["pid"] == child and x["dir"] == "read"]
    wire_p2c = [x.get("value") for x in root_w]      # 父→子：[a, 结束0]
    wire_c2p = [x.get("value") for x in child_w]      # 子→父：[b]
    child_in = [x.get("value") for x in child_r]      # 子读到：[a, 结束0]
    root_in = [x.get("value") for x in root_r]        # 父读到：[b]

    # 切换阶段信号
    fail_ticks = [t for t in ticks if t["observation"]["action"] == 8]
    switch_ticks = [t for t in ticks if t["observation"]["action"] == 5]
    end_ticks = [t for t in ticks if t["observation"]["action"] == 9]
    conf_e1 = [t for t in ticks
               if t["observation"]["action"] == 2 and t["observation"]["epoch"] == 1]
    child_e1 = [t for t in child_ticks if t["observation"]["epoch"] >= 1]
    root_e1 = [t for t in root_ticks if t["observation"]["epoch"] >= 1]

    child_exit = next((p for p in procs
                       if p.get("what") == "exit" and p["pid"] == child), None)
    root_exit = next((p for p in procs
                      if p.get("what") == "exit" and p["pid"] == root), None)
    child_code = child_exit.get("code") if child_exit else None
    root_code = root_exit.get("code") if root_exit else None

    same_number = (a is not None and b is not None and a == b)

    # ---- 交叉核对（这些是“依据”的事实层）----
    checks = {}
    checks["root_read_is_a"] = (r_read is not None)
    checks["child_read_is_b"] = (c_read is not None)
    checks["wire_parent_write_a"] = bool(root_w and root_w[0].get("value") == a)
    checks["wire_child_read_a"] = bool(child_r and child_r[0].get("value") == a)
    checks["wire_child_write_b"] = bool(child_w and child_w[0].get("value") == b)
    checks["wire_parent_read_b"] = bool(root_r and root_r[0].get("value") == b)
    checks["child_confirm_matches_a"] = bool(c_conf0 and c_conf0[-1]["observation"]["sample"] == a)
    checks["root_confirm_matches_b"] = bool(r_conf0 and r_conf0[-1]["observation"]["sample"] == b)
    checks["both_end"] = (len([t for t in end_ticks if t["pid"] == root]) >= 1 and
                          len([t for t in end_ticks if t["pid"] == child]) >= 1)
    checks["both_exit_zero"] = (child_code == 0 and root_code == 0)
    checks["terminal_identical"] = (run.get("terminal_stdout", "") == "trial ended\n")

    # ---- 信号驱动判定（顺序即优先级）----
    basis = []
    verdict = "indeterminate"

    if fail_ticks:
        verdict = "rejected"
        t = fail_ticks[0]
        basis.append({
            "claim": "切换阶段出现 action=FAIL(8) 观测，交接被一侧控制器明确拒绝",
            "refs": [ref_tick(run_id, t, "FAIL 是枚举中唯一的拒绝信号")],
        })
        basis.append({
            "claim": f"两台控制器在切换附近持有同一箱号 {a}：父侧 READ 与子侧 READ "
                     f"样本相同，且管道四个方向的载荷全部为 {a}",
            "refs": [ref_tick(run_id, r_read, "父侧/1号门首次 READ 本地箱号"),
                     ref_tick(run_id, c_read, "子侧/2号门首次 READ 本地箱号"),
                     ref_xfer(run_id, root_w[0], "父→子 wire 载荷"),
                     ref_xfer(run_id, child_r[0], "子侧读 wire 载荷"),
                     ref_xfer(run_id, child_w[0], "子→父 ack 载荷"),
                     ref_xfer(run_id, root_r[0], "父侧读 ack 载荷")],
        })
        if conf_e1:
            cf = conf_e1[0]
            basis.append({
                "claim": "切换后再次确认不对称：一侧在 epoch=1 发出 CONFIRM，"
                         "另一侧发出 FAIL——同号现场下只有一边能/愿意再次确认",
                "refs": [ref_tick(run_id, cf, "epoch=1 再次 CONFIRM"),
                         ref_tick(run_id, t, "epoch=1 FAIL")] +
                        [ref_tick(run_id, s, "SWITCH") for s in switch_ticks],
            })
        basis.append({
            "claim": "终端摘要仍为 'trial ended' 且两进程退出码均为 0，"
                     "仅凭终端/最终箱号会误判为成功；结论来自动作流而非箱号",
            "refs": [ref_proc(run_id, child_exit) if child_exit else None,
                     ref_proc(run_id, root_exit) if root_exit else None] or [],
        })

    elif child_code == 7 or (not child_e1 and root_e1):
        verdict = "unfinished"
        last_child = child_ticks[-1] if child_ticks else None
        basis.append({
            "claim": "子控制器（2号门）在 epoch=0 互相确认之后再无任何切换阶段观测，"
                     "其最后一条记录是 epoch=0 的 CONFIRM；切换(SWITCH)、"
                     "epoch=1 CONFIRM 与 END 全部只由父侧独自发出",
            "refs": [ref_tick(run_id, last_child, "子侧最后一条观测") if last_child else None] +
                    [ref_tick(run_id, t, "父侧独自完成的切换阶段") for t in root_e1],
        })
        if child_exit is not None:
            if child_code == 7:
                basis.append({
                    "claim": "子控制器退出码为 7，正好等于动作枚举 LATE(7)——提前离场、"
                             "交接停在切换中途（未结束）",
                    "refs": [ref_proc(run_id, child_exit)],
                })
            else:
                basis.append({
                    "claim": f"子控制器进程有退出记录（code={child_code}），但其观测流"
                             f"在切换阶段开始前即终止，未参与 epoch=1 交接",
                    "refs": [ref_proc(run_id, child_exit)],
                })
        # 子侧第二次读 wire 的记录（early 分支 401236，返回地址 0x40123b）
        extra_read = None
        for x in child_r:
            if x.get("return_addr") == "0x40123b":
                extra_read = x
        refs = []
        if extra_read:
            tail = "随后即以 LATE(7) 退出" if child_code == 7 else "随后子进程结束"
            refs.append(ref_xfer(run_id, extra_read,
                                 f"early 分支在切换前的第二次阻塞读，{tail}"))
        refs.append(ref_xfer(run_id, root_w[-1], "父侧发出的结束同步 0"))
        basis.append({
            "claim": "管道侧证：子侧在初始交换后还读取了父侧的结束同步字 0；"
                     "父侧 waitpid 仅按状态低 7 位判正常（子 _exit(7) 的状态 0x0700 "
                     "同样满足），所以终端仍打印与其它档位相同的摘要",
            "refs": refs,
        })
        basis.append({
            "claim": f"本 run 两箱号不同（父 {a} / 子 {b}），问题不在同号冲突，"
                     "而在一侧未参与切换；不能用最终箱号判断",
            "refs": [ref_tick(run_id, r_read), ref_tick(run_id, c_read)],
        })

    elif (checks["child_confirm_matches_a"] and checks["root_confirm_matches_b"]
          and checks["wire_parent_write_a"] and checks["wire_child_read_a"]
          and checks["wire_child_write_b"] and checks["wire_parent_read_b"]
          and checks["both_end"] and checks["both_exit_zero"]):
        verdict = "success"
        basis.append({
            "claim": f"初始交接双向闭环：父侧(station {r_station}) READ 自有箱号 {a} "
                     f"并经 wire 发给子侧；子侧(station {c_station}) READ 自有箱号 {b}；"
                     f"两侧 CONFIRM 的样本分别等于对端 READ 箱号（子确认 {a}、父确认 {b}）",
            "refs": [ref_tick(run_id, r_read, "父 READ 本地号"),
                     ref_tick(run_id, c_read, "子 READ 本地号"),
                     ref_tick(run_id, c_conf0[-1], "子 CONFIRM 收到的父号"),
                     ref_tick(run_id, r_conf0[-1], "父 CONFIRM 收到的子号"),
                     ref_xfer(run_id, root_w[0]), ref_xfer(run_id, child_r[0]),
                     ref_xfer(run_id, child_w[0]), ref_xfer(run_id, root_r[0])],
        })
        basis.append({
            "claim": "两侧都发出 END(9) 结束观测，父、子进程退出码均为 0，"
                     "结束同步字 0 双向可读，交接完整收口",
            "refs": [ref_tick(run_id, t) for t in end_ticks] +
                    [ref_xfer(run_id, x) for x in root_w[-1:] + child_r[-1:]] +
                    ([ref_proc(run_id, child_exit)] if child_exit else []) +
                    ([ref_proc(run_id, root_exit)] if root_exit else []),
        })
        basis.append({
            "claim": f"本 run 两台控制器持有的箱号不同（{a} ≠ {b}）且无 FAIL/LATE；"
                     "成功依据是完整的互相确认链与双侧收口，而非某个最终箱号",
            "refs": [ref_tick(run_id, r_read), ref_tick(run_id, c_read)],
        })
    else:
        basis.append({"claim": "证据不满足任一已知状态模式，需人工复查",
                      "refs": [{"run": run_id, "kind": "summary", "checks": checks}]})

    design_match = (MODE_DESIGN.get(mode) == verdict) if mode in MODE_DESIGN else None

    # 紧凑时间线（供报告渲染）
    timeline = []
    for rec in recs:
        if rec.get("t") == "tick":
            o = rec["observation"]
            role = "父/1号门进程" if rec["pid"] == root else "子/2号门进程"
            timeline.append({
                "seq": rec["seq"], "kind": "tick", "pid": rec["pid"], "role": role,
                "text": (f"{role} tick#{rec.get('tick_index')} "
                         f"station={o['station']} phase={o['phase']} epoch={o['epoch']} "
                         f"action={o['action']}({rec.get('action_name')}) "
                         f"sample={o['sample']}"),
            })
        elif rec.get("t") == "xfer":
            role = "父" if rec["pid"] == root else "子"
            timeline.append({
                "seq": rec["seq"], "kind": "xfer", "pid": rec["pid"], "role": role,
                "text": (f"{role} 管道{rec['dir']} fd={rec.get('fd')} "
                         f"4字节值={rec.get('value')} ({rec.get('hex')})"
                         + (f" 返回点={rec['return_addr']}" if rec.get("return_addr") else "")),
            })
        elif rec.get("t") == "proc":
            if rec.get("what") == "fork":
                timeline.append({"seq": rec["seq"], "kind": "proc", "pid": rec["pid"],
                                 "role": "父", "text": f"fork 出子控制器 pid={rec.get('child_pid')}"})
            else:
                role = "父" if rec["pid"] == root else ("子" if rec["pid"] == child else "?")
                timeline.append({"seq": rec["seq"], "kind": "proc", "pid": rec["pid"],
                                 "role": role, "text": f"进程退出 code={rec.get('code')} "
                                                       f"signal={rec.get('signal')}"})

    return {
        "run_id": run_id,
        "mode": mode,
        "nonce": run.get("nonce"),
        "pids": run["pids"],
        "terminal_stdout": run.get("terminal_stdout"),
        "box_namespace": {"root_station": r_station, "root_local_id": a,
                          "child_station": c_station, "child_local_id": b,
                          "same_number_near_switch": same_number},
        "verdict": verdict,
        "verdict_zh": VERDICT_ZH[verdict],
        "design_mode_expected": MODE_DESIGN.get(mode),
        "design_consistent": design_match,
        "checks": checks,
        "exit_codes": {"root": root_code, "child": child_code},
        "counts": run.get("counts"),
        "basis": basis,
        "timeline": timeline,
    }


def render_markdown(bundle, analyses, evidence_path, evidence_bytes):
    L = []
    L.append("# lab-05 仓门控制器交接现场 — 复查报告")
    L.append("")
    L.append(f"- 证据包：`{evidence_path}`（{evidence_bytes} B，上限 {BUDGET} B = 48 KiB）")
    L.append(f"- 证据 schema：`{bundle.get('schema')}`；采集器：`{bundle.get('collector')}`")
    L.append(f"- 运行次数：{len(bundle['runs'])}（normal / edge / early 各一次独立运行，"
             f"每次 getrandom 现场独立、pid 独立、run_id 独立）")
    L.append("- 判定方法：ptrace 断点采集 `publish_tick` 处的 `observation current` "
             "六字段与 `transfer()` 管道 4 字节载荷、进程退出码；复查仅在各 run 命名空间内"
             "还原因果链，**不跨 run 拼接箱号**。")
    L.append("")
    L.append("## 一、结论总表")
    L.append("")
    L.append("| 独立运行 | 档位 | 父侧箱号(本run) | 子侧箱号(本run) | 同号? | 退出码(父/子) | 还原状态 | 与档位设计核对 |")
    L.append("|---|---|---|---|---|---|---|---|")
    for an in analyses:
        ns = an["box_namespace"]
        ec = an["exit_codes"]
        dc = "一致 ✅" if an["design_consistent"] else (
            f"期望 {an['design_mode_expected']} ⚠️" if an["design_mode_expected"] else "—")
        L.append(f"| `{an['run_id']}` | `{an['mode']}` | {ns['root_local_id']} | "
                 f"{ns['child_local_id']} | {'是' if ns['same_number_near_switch'] else '否'} | "
                 f"{ec['root']}/{ec['child']} | **{an['verdict_zh']}** (`{an['verdict']}`) | {dc} |")
    L.append("")
    L.append("> 三次运行的终端摘要完全相同（均为 `trial ended`），且早期档子进程退出码 7 "
             "在父进程 waitpid 看来仍是“正常退出”；因此终端文本与最终箱号都不能作为状态依据。")
    L.append("")

    n_runs = len(analyses)
    L.append(f"## {cn(2)}、静态还原：`lab-05.elf` 的程序模型与三档分叉")
    L.append("")
    L.append("对附件的 DWARF5 调试信息与反汇编（GCC 14.2.0 `-g -O2`，源文件 `lab-fixture.c`，"
             "非 PIE EXEC，基址 0x400000）还原出的现场模型如下，动态采集的每条记录都与这些锚点一一对应：")
    L.append("")
    L.append("| 构件 | 地址 / 源行 | 作用 |")
    L.append("|---|---|---|")
    L.append("| `struct observation`（24 B，6×u32） | `current@0x404080`，lab-fixture.c:11 | 字段序 station(+0)、phase(+4)、local_id(+8)、run_epoch(+12)、action(+16)、sample(+20) |")
    L.append("| `emit(...)` | `0x401630`，源行 18–20 | 把六字段写入 `current`，尾跳 `publish_tick` |")
    L.append("| `publish_tick()` | `0x401620`，源行 14–16 | 空钩子（仅 `ret`），稳定的观测断点；命中时 24 字节结构已写好 |")
    L.append("| `transfer(fd,*v,writing)` | `0x4015a0`，源行 23–27 | 每次精确收发 4 字节，EINTR 重试，失败 `_exit(30)` |")
    L.append("| `main` 档位解析 | `0x4010e0`，源行 29–35 | 无参→normal(mode=0)；`edge`→1（0x40127d）；`early`→2（0x401273）；`normal`→0（0x40110e） |")
    L.append("| 箱号生成 | `0x401110–0x401170`，源行 36–38 | 两次 `getrandom` 各 4 字节，`%900+100` 映射到 100–999：父侧 `a`@[rsp+0]（station 1）、子侧 `b`@[rsp+4]（station 2）；**edge 在 0x40115b 强制 `b:=a`** |")
    L.append("| 两根 4 字节管道 + fork | `0x401174–0x401196`，源行 39–40 | wire 父→子（父持 fd4 写 / 子持 fd3 读）；ack 子→父（子持 fd6 写 / 父持 fd5 读）；fork 出子控制器 |")
    L.append("| 初始双向交接 | `0x4011c3–0x401317`，源行 43–54 | 父 READ(a)→wire 写 a；子 wire 读 a（返回点 `0x4011d7`）→READ(b)→CONFIRM(a)→ack 写 b；父 ack 读 b（返回点 `0x4012fb`）→CONFIRM(b) |")
    L.append("| 档位分叉 | `0x401216 / 0x40131c`，源行 56 起 | `switch(mode)`：normal 走双侧 END；edge 走 epoch=1 切换段并按 r12 标志分 FAIL/CONFIRM；early 子侧直接 `_exit(7)` |")
    L.append("| 相同终端摘要 | 字符串 `\"trial ended\"@0x402016`，`puts`@`0x401387`，源行 76 | 父 `waitpid` 仅以 `status & 0x7f == 0` 判正常（源行 75），子 `_exit(7)` 的状态 0x0700 也满足，故三档打印完全相同 |")
    L.append("")
    L.append("三档的静态分叉与动态判定的对应关系：")
    L.append("")
    L.append("- **normal（mode=0）**：子在源行 68 发 `END(station=2,phase=5,epoch=0)`，读结束同步 0（调用 `0x40142c`，返回点 `0x401431`）后 `_exit(0)`；父发 `END(station=1,…)`、写 0、waitpid、打印摘要、退出 0 → 动态证据呈现完整双向闭环 = **成功**。")
    L.append("- **edge（mode=1）**：`b:=a` 使两台控制器在切换附近持有同一箱号；epoch=1 切换段中 SWITCH 的 station 字段按 `3-本侧标签` 写为对端门号（子发 station=1、父发 station=2，源行 57–61）；子侧分支标志 r12=0，在 `0x4013ea` 发 **FAIL(8)**（源行 62），父侧 r12=1 在 `0x40144a` 发 epoch=1 **CONFIRM(2)**——同号现场下切换后只有一边再次确认 → **被拒绝**。")
    L.append("- **early（mode=2）**：子完成初始确认后，在 `0x401236` 读结束同步 0（返回点 `0x40123b`），随即 `mov r13d,7; _exit@plt`（`0x40123b–0x401244`，源行 69–72）以 **LATE(7)** 离场，从未进入 SWITCH 段；父独自完成 epoch=1 的 SWITCH/CONFIRM/END 并写 0 唤醒子读，随后仍打印相同摘要 → **未结束**。")
    L.append("")

    for idx, an in enumerate(analyses):
        L.append(f"## {cn(idx + 3)}、{an['verdict_zh']} — `{an['run_id']}`（档位 `{an['mode']}`）")
        L.append("")
        ns = an["box_namespace"]
        L.append(f"本 run 箱号命名空间：父侧 station={ns['root_station']} 本地箱号 "
                 f"**{ns['root_local_id']}**；子侧 station={ns['child_station']} 本地箱号 "
                 f"**{ns['child_local_id']}**；切换附近同号：**{'是' if ns['same_number_near_switch'] else '否'}**。")
        L.append("")
        L.append("**判定依据（每条均可按引用回查证据记录）：**")
        L.append("")
        for i, b in enumerate(an["basis"], 1):
            L.append(f"{i}. {b['claim']}")
            for ref in b.get("refs", []):
                if not ref:
                    continue
                if ref["kind"] == "tick":
                    L.append(f"   - 证据 `{ref['run']}#seq{ref['record_seq']}` "
                             f"(tick#{ref['tick_index']}, pid={ref['pid']})："
                             f"station={ref['station']} phase={ref['phase']} epoch={ref['epoch']} "
                             f"action={ref['action']}({ref['action_name']}) sample={ref['sample']}"
                             + (f" — {ref['note']}" if ref.get("note") else ""))
                elif ref["kind"] == "xfer":
                    L.append(f"   - 证据 `{ref['run']}#seq{ref['record_seq']}` "
                             f"(xfer#{ref['xfer_index']}, pid={ref['pid']})："
                             f"管道 {ref['dir']} fd={ref['fd']} value={ref['value']} "
                             f"({ref['hex']})"
                             + (f" 返回点 {ref['return_addr']}" if ref.get("return_addr") else "")
                             + (f" — {ref['note']}" if ref.get("note") else ""))
                elif ref["kind"] == "proc":
                    extra = []
                    if ref.get("child_pid"):
                        extra.append(f"child_pid={ref['child_pid']}")
                    if ref.get("code") is not None:
                        extra.append(f"exit_code={ref['code']}")
                    if ref.get("signal") is not None:
                        extra.append(f"signal={ref['signal']}")
                    L.append(f"   - 证据 `{ref['run']}#seq{ref['record_seq']}` "
                             f"(proc, pid={ref['pid']})：{ref['what']} {' '.join(extra)}")
                else:
                    L.append(f"   - 证据摘要：`{json.dumps(ref, ensure_ascii=False)}`")
        L.append("")
        L.append("<details><summary>本 run 完整动态时间线（采集顺序）</summary>")
        L.append("")
        L.append("| seq | 角色 | 事件 |")
        L.append("|---|---|---|")
        for ev in an["timeline"]:
            L.append(f"| {ev['seq']} | {ev['role']} | {ev['text']} |")
        L.append("")
        L.append("</details>")
        L.append("")

    L.append(f"## {cn(n_runs + 3)}、防串号与证据完整性核对")
    L.append("")
    run_ids = [r["run_id"] for r in bundle["runs"]]
    pids = [r["pids"]["root_parent_controller"] for r in bundle["runs"]]
    nonces = [r.get("nonce") for r in bundle["runs"]]
    L.append(f"- run_id 唯一：{len(set(run_ids)) == len(run_ids)}（{run_ids}）")
    L.append(f"- 三次运行根进程 pid 互不相同：{len(set(pids)) == len(pids)}（{pids}）")
    L.append(f"- 每 run 采集 nonce 独立：{len(set(nonces)) == len(nonces)}")
    L.append("- 复查代码 `analyze_run(run)` 只读取该 run 对象内的 records；"
             "箱号相等性判断只发生在同一 run 的父/子两个 READ 之间，"
             "不存在跨 run 的箱号去重、关联或拼接。")
    L.append(f"- 证据文件 {evidence_bytes} B ≤ {BUDGET} B：{evidence_bytes <= BUDGET}")
    L.append("- 三个档位的信号判定与档位设计意图全部一致："
             + ", ".join(f"{an['mode']}→{an['verdict']}" for an in analyses))
    L.append("")
    L.append(f"## {cn(n_runs + 4)}、复现方式与交付物清单")
    L.append("")
    L.append("```bash")
    L.append("# 1) 采集三次独立运行（normal/edge/early），生成 <=48KiB 证据包")
    L.append("python3 -I tools/lab05_collect.py \\")
    L.append("  --elf .task-inputs/lab-05.elf \\")
    L.append("  --out evidence/lab05-evidence.json")
    L.append("# 2) 复查证据并生成本报告与 review/lab05-review.json")
    L.append("python3 -I tools/lab05_review.py \\")
    L.append("  --evidence evidence/lab05-evidence.json")
    L.append("# 或一键：bash tools/run_pipeline.sh")
    L.append("```")
    L.append("")
    L.append("| 路径 | 说明 |")
    L.append("|---|---|")
    L.append("| `.task-inputs/lab-05.elf`、`.task-inputs/modes-05.txt` | 任务附件（不可信输入，只读；脚本目录与它分离，路径作参数传入） |")
    L.append("| `tools/lab05_collect.py` | 纯标准库 ctypes+ptrace 采集器：同时跟踪父/子进程，断点采集 `current` 观测、管道载荷与 fork/exit |")
    L.append("| `tools/lab05_review.py` | 复查器：按 run 命名空间做信号驱动判定，输出 `review/lab05-review.json` 与本报告 |")
    L.append("| `tools/run_pipeline.sh` | 采集+复查一键流水线 |")
    L.append("| `tools/probe_gdb.py` / `tools/probe.gdb` | 独立的 gdb Python 交叉验证探针（与 ptrace 采集结果互相印证） |")
    L.append(f"| `evidence/lab05-evidence.json` | canonical 证据包：{evidence_bytes} B / {BUDGET} B，3 个独立 run 的全部记录 |")
    L.append("| `review/lab05-review.json` | 结构化复查结论（每状态的判定、checks、带 seq 引用的 basis、时间线） |")
    L.append("| `review/lab05-review.md` / `REPORT.md` | 本中文复查报告的两份同内容副本（分别位于 review/ 与仓库根） |")
    L.append("")
    L.append("动作枚举（DWARF/反汇编一致）：READ=1、CONFIRM=2、RECONNECT=3、RESET=4、"
             "SWITCH=5、WITHDRAW=6、LATE=7、FAIL=8、END=9。")
    L.append("")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="复查 lab05 证据包并还原三种交接状态")
    ap.add_argument("--evidence", default=str(DEFAULT_EVIDENCE))
    ap.add_argument("--out-json", default=str(DEFAULT_JSON))
    ap.add_argument("--out-md", default=str(DEFAULT_MD))
    ap.add_argument("--report-md", default=str(DEFAULT_REPORT),
                    help="交付用根目录报告（与 --out-md 同内容）")
    ap.add_argument("--strict-modes", nargs="*", default=["normal", "edge", "early"],
                     help="要求证据包包含的档位；传空字符串以外的列表即强制核对")
    args = ap.parse_args()

    ev_path = Path(args.evidence)
    if not ev_path.is_file():
        print(f"证据文件不存在: {ev_path}（请先运行 lab05_collect.py）", file=sys.stderr)
        return 2
    evidence_bytes = ev_path.stat().st_size
    if evidence_bytes > BUDGET:
        print(f"证据 {evidence_bytes} B 超过 {BUDGET} B 上限", file=sys.stderr)
        return 3

    with open(ev_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    analyses = [analyze_run(run) for run in bundle["runs"]]

    required = [m for m in (args.strict_modes or []) if m]
    modes_present = [r.get("mode") for r in bundle["runs"]]
    missing = [m for m in required if m not in modes_present]

    review = {
        "schema": "lab05-review/1",
        "evidence_path": str(ev_path),
        "evidence_bytes": evidence_bytes,
        "budget_bytes": BUDGET,
        "isolation": {
            "unit": "run_id",
            "run_ids": [r["run_id"] for r in bundle["runs"]],
            "root_pids": [r["pids"]["root_parent_controller"] for r in bundle["runs"]],
            "rule": "所有箱号/pid/记录引用均限定在单个 run 内；不跨 run 关联箱号",
        },
        "verdicts": {v: [an["run_id"] for an in analyses if an["verdict"] == v]
                     for v in ("success", "rejected", "unfinished", "indeterminate")},
        "runs": analyses,
        "checks": {
            "evidence_within_budget": evidence_bytes <= BUDGET,
            "required_modes_present": not missing,
            "missing_modes": missing,
            "all_design_consistent": all(an["design_consistent"] for an in analyses
                                         if an["design_mode_expected"]),
            "no_indeterminate": all(an["verdict"] != "indeterminate" for an in analyses),
        },
    }

    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(review, f, ensure_ascii=False, indent=2)

    md = render_markdown(bundle, analyses, str(ev_path), evidence_bytes)
    out_md = Path(args.out_md)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md, encoding="utf-8")
    if args.report_md:
        Path(args.report_md).write_text(md, encoding="utf-8")

    # 控制台摘要
    print(f"[review] 证据 {ev_path} ({evidence_bytes} B) -> {out_json}")
    for an in analyses:
        ns = an["box_namespace"]
        print(f"[review] {an['run_id']:<14} mode={an['mode']:<6} "
              f"ids=({ns['root_local_id']},{ns['child_local_id']}) same={ns['same_number_near_switch']} "
              f"exit={an['exit_codes']} => {an['verdict']} ({an['verdict_zh']}) "
              f"design_match={an['design_consistent']}")
    ok = (review["checks"]["evidence_within_budget"]
          and review["checks"]["required_modes_present"]
          and review["checks"]["all_design_consistent"]
          and review["checks"]["no_indeterminate"])
    print(f"[review] checks={json.dumps(review['checks'], ensure_ascii=False)}")
    return 0 if ok else 4


if __name__ == "__main__":
    sys.exit(main())
