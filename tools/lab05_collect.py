#!/usr/bin/env python3
"""lab05_collect.py — 采集 lab-05.elf 三台/三档运行的动态现场证据。

设计要点（与 /workspace/.task-inputs/lab-05.elf 的 DWARF/反汇编对应）：
  * 程序 fork 出第二台仓门控制器，父子通过两根 4 字节管道交换箱号；
    终端只 puts("trial ended")，箱号只存在于全局 volatile observation
    `current` (0x404080, 6 x uint32: station,phase,id,epoch,action,sample)。
  * emit() 每次写完 current 后尾调用空函数 publish_tick() (0x401620)，
    这是稳定的采集断点；transfer() (0x4015a0, 签名
    transfer(int fd, uint32_t *value, int writing)) 是管道 4 字节读写点。
  * 本采集器只用 Python 标准库 + ctypes ptrace：
      - 在 publish_tick / transfer 入口下软件断点，读取 current 与寄存器/内存；
      - 对 transfer 的读操作在其返回地址下一次性断点，取回 4 字节载荷；
      - PTRACE_O_TRACEFORK 跟踪 fork 出的子控制器，记录每个进程退出码；
      - 被追踪程序的 stdout 重定向到管道，原样保存 “trial ended” 摘要。
  * 每个档位是一次完全独立的运行（独立 getrandom 现场、独立 pid、独立 run_id），
    证据按 run 分命名空间；输出单个 JSON 证据包并强制 <= 48 KiB。

用法：
  python3 -I tools/lab05_collect.py \
      --elf /workspace/.task-inputs/lab-05.elf \
      --out /workspace/evidence/lab05-evidence.json
"""

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import select
import signal
import struct
import sys
import time

DEBUG = os.environ.get("LAB05_DEBUG") == "1"

def dbg(*args):
    if DEBUG:
        print("[dbg]", time.monotonic(), *args, file=sys.stderr, flush=True)

# ---------------------------------------------------------------- ptrace 常量
PTRACE_TRACEME = 0
PTRACE_PEEKDATA = 2
PTRACE_POKEDATA = 5
PTRACE_CONT = 7
PTRACE_SINGLESTEP = 9
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_SETOPTIONS = 0x4200
PTRACE_GETEVENTMSG = 0x4201
PTRACE_O_TRACEFORK = 0x00000002
PTRACE_O_TRACEVFORK = 0x00000004
PTRACE_O_TRACEEXEC = 0x00000010

# ptrace 事件号（wait status 高 16 位中的事件字节）
PTRACE_EVENT_FORK = 1
PTRACE_EVENT_VFORK = 2
PTRACE_EVENT_CLONE = 3
PTRACE_EVENT_EXEC = 4
PTRACE_EVENT_EXIT = 6

WALL_WAIT = 0x40000000  # __WALL：等待被 ptrace 跟踪的孙进程
SIGTRAP = 5

# 由 lab-05.elf 符号/DWARF 确定的固定地址（该 ELF 为非 PIE EXEC）
TICK_ADDR = 0x401620      # publish_tick()：emit 写好 current 后的尾调用钩子
CURRENT_ADDR = 0x404080   # volatile struct observation current[6]
XFER_ADDR = 0x4015A0      # transfer(int fd, uint32_t *value, int writing)

# 枚举 phase/action（lab-fixture.c 第 10 行 DWARF）
ACTION_NAMES = {
    1: "READ", 2: "CONFIRM", 3: "RECONNECT", 4: "RESET",
    5: "SWITCH", 6: "WITHDRAW", 7: "LATE", 8: "FAIL", 9: "END",
}
TICK_FIELDS = ("station", "phase", "id", "epoch", "action", "sample")

_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_libc.ptrace.restype = ctypes.c_long
_libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]


class UserRegs(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_uint64), ("r14", ctypes.c_uint64),
        ("r13", ctypes.c_uint64), ("r12", ctypes.c_uint64),
        ("rbp", ctypes.c_uint64), ("rbx", ctypes.c_uint64),
        ("r11", ctypes.c_uint64), ("r10", ctypes.c_uint64),
        ("r9", ctypes.c_uint64), ("r8", ctypes.c_uint64),
        ("rax", ctypes.c_uint64), ("rcx", ctypes.c_uint64),
        ("rdx", ctypes.c_uint64), ("rsi", ctypes.c_uint64),
        ("rdi", ctypes.c_uint64), ("orig_rax", ctypes.c_uint64),
        ("rip", ctypes.c_uint64), ("cs", ctypes.c_uint64),
        ("eflags", ctypes.c_uint64), ("rsp", ctypes.c_uint64),
        ("ss", ctypes.c_uint64), ("fs_base", ctypes.c_uint64),
        ("gs_base", ctypes.c_uint64), ("ds", ctypes.c_uint64),
        ("es", ctypes.c_uint64), ("fs", ctypes.c_uint64),
        ("gs", ctypes.c_uint64),
    ]


def ptrace(request, pid, addr=0, data=0):
    """调用 ptrace；PEEK 返回字，其余返回 0；失败抛 OSError。

    argtypes 已把 addr/data 声明为 c_void_p：整数按 64 位指针传递，
    ctypes.byref(struct) 可直接作为 data 传入（GETREGS/GETEVENTMSG）。
    """
    ctypes.set_errno(0)
    r = _libc.ptrace(request, pid, addr, data)
    e = ctypes.get_errno()
    if r == -1 and e:
        raise OSError(e, os.strerror(e), f"ptrace({request:#x}, pid={pid})")
    return r


def peek_word(pid, addr):
    return ptrace(PTRACE_PEEKDATA, pid, addr, 0) & 0xFFFFFFFFFFFFFFFF


def poke_word(pid, addr, word):
    ptrace(PTRACE_POKEDATA, pid, addr, word & 0xFFFFFFFFFFFFFFFF)


def read_mem(pid, addr, n):
    out = bytearray()
    a = addr
    while len(out) < n:
        w = peek_word(pid, a)
        chunk = struct.pack("<Q", w)
        take = min(8, n - len(out))
        out += chunk[:take]
        a += 8
    return bytes(out[:n])


def get_regs(pid):
    regs = UserRegs()
    ptrace(PTRACE_GETREGS, pid, 0, ctypes.byref(regs))
    return regs


def set_regs(pid, regs):
    ptrace(PTRACE_SETREGS, pid, 0, ctypes.byref(regs))


def wifexited(s):
    # 正常退出：低 7 位为 0，退出码在 bits 8-15
    return (s & 0x7F) == 0


def wexitstatus(s):
    return (s >> 8) & 0xFF


def wifsignaled(s):
    # 被信号杀死：低 7 位是信号号（1..126）；0=退出，0x7f=停止
    sig = s & 0x7F
    return sig != 0 and sig != 0x7F


def wtermsig(s):
    return s & 0x7F


def wifstopped(s):
    # 停止状态低 8 位恰为 0x7f
    return (s & 0xFF) == 0x7F


def wstopsig(s):
    return (s >> 8) & 0xFF


def ptrace_event(s):
    return (s >> 16) & 0xFF


class RunTrace:
    """一次档位运行的完整 ptrace 会话。"""

    def __init__(self, elf_path, mode, run_id):
        self.elf_path = elf_path
        self.mode = mode
        self.run_id = run_id
        self.records = []
        self.seq = 0
        self.tick_n = 0
        self.xfer_n = 0
        self.pid_seq = {}          # pid -> 该进程内事件序号
        self.tracees = {}          # pid -> {"step": None|(persist,addr), "pending_read": dict}
        self.bps = {}              # pid -> {addr: {"orig": word, "kind": str, "once": bool}}
        self.orig_word_cache = {}  # addr -> 原始 8 字节字（同一 ELF 映射）
        self.root_pid = None
        self.child_pid = None
        self.alive = 0
        self.terminal = b""
        self.start_ns = 0
        self.end_ns = 0

    # ------------------------------------------------------------ 记录
    def _next_seq(self):
        self.seq += 1
        return self.seq

    def _pid_seq_next(self, pid):
        self.pid_seq[pid] = self.pid_seq.get(pid, 0) + 1
        return self.pid_seq[pid]

    def rec(self, obj):
        obj["seq"] = self._next_seq()
        obj["ts_ns"] = time.monotonic_ns() - self.start_ns
        self.records.append(obj)

    # ------------------------------------------------------------ 断点
    def _orig_word(self, pid, addr):
        if addr not in self.orig_word_cache:
            self.orig_word_cache[addr] = peek_word(pid, addr)
        return self.orig_word_cache[addr]

    def install_bp(self, pid, addr, kind, once=False):
        orig = self._orig_word(pid, addr)
        self.bps.setdefault(pid, {})[addr] = {"orig": orig, "kind": kind, "once": once}
        poke_word(pid, addr, (orig & ~0xFF) | 0xCC)

    def restore_bp_byte(self, pid, addr):
        bp = self.bps[pid][addr]
        poke_word(pid, addr, bp["orig"])

    def reinsert_bp(self, pid, addr):
        bp = self.bps[pid][addr]
        poke_word(pid, addr, (bp["orig"] & ~0xFF) | 0xCC)

    def remove_bp(self, pid, addr):
        self.restore_bp_byte(pid, addr)
        del self.bps[pid][addr]

    def init_tracee(self, pid, is_root=False):
        ptrace(PTRACE_SETOPTIONS, pid, 0,
               PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC)
        self.tracees[pid] = {"step": None, "pending_read": None}
        self.bps[pid] = {}
        # 校验钩子首字节，防止地址/二进制不匹配时静默采错
        if is_root:
            if (peek_word(pid, TICK_ADDR) & 0xFF) != 0xC3:  # publish_tick: ret
                raise RuntimeError(f"{TICK_ADDR:#x} 首字节不是 ret，二进制与分析不一致")
            if (peek_word(pid, XFER_ADDR) & 0xFF) != 0x55:  # transfer: push rbp
                raise RuntimeError(f"{XFER_ADDR:#x} 首字节不是 push rbp，二进制与分析不一致")
        self.install_bp(pid, TICK_ADDR, "tick")
        self.install_bp(pid, XFER_ADDR, "xfer")

    def arm_step_over(self, pid, addr, persist):
        """当前停在 addr 的 int3 上：还原原字节、RIP 回退、单步一条指令。"""
        self.restore_bp_byte(pid, addr)
        regs = get_regs(pid)
        dbg("arm_step", pid, "at", hex(addr), "rip_before", hex(regs.rip),
            "persist", persist)
        regs.rip = addr
        set_regs(pid, regs)
        self.tracees[pid]["step"] = ("persist" if persist else "once", addr)
        r = ptrace(PTRACE_SINGLESTEP, pid, 0, 0)
        dbg("arm_step", pid, "PTRACE_SINGLESTEP ret", r,
            "step_state", self.tracees[pid]["step"])

    # ------------------------------------------------------------ 事件处理
    def on_tick(self, pid):
        vals = struct.unpack("<6I", read_mem(pid, CURRENT_ADDR, 24))
        self.tick_n += 1
        tick = dict(zip(TICK_FIELDS, vals))
        self.rec({
            "t": "tick", "pid": pid, "pid_seq": self._pid_seq_next(pid),
            "tick_index": self.tick_n,
            "action_name": ACTION_NAMES.get(tick["action"], f"UNK_{tick['action']}"),
            "observation": tick,
        })

    def on_xfer_entry(self, pid, regs):
        fd = regs.rdi & 0xFFFFFFFF
        buf = regs.rsi
        writing = regs.rdx & 0xFFFFFFFF
        tstate = self.tracees[pid]
        if writing == 1:
            try:
                value = struct.unpack("<I", read_mem(pid, buf, 4))[0]
            except OSError:
                value = None
            self.xfer_n += 1
            self.rec({
                "t": "xfer", "pid": pid, "pid_seq": self._pid_seq_next(pid),
                "xfer_index": self.xfer_n, "dir": "write", "fd": fd,
                "value": value, "hex": f"{value:08x}" if value is not None else None,
            })
            self.arm_step_over(pid, XFER_ADDR, persist=True)
        else:
            retaddr = peek_word(pid, regs.rsp) & 0xFFFFFFFFFFFFFFFF
            tstate["pending_read"] = {"fd": fd, "buf": buf, "ret": retaddr}
            # 在 transfer 返回地址装一次性断点，取回 read() 得到的 4 字节
            self.install_bp(pid, retaddr, "ret", once=True)
            self.arm_step_over(pid, XFER_ADDR, persist=True)

    def on_ret_bp(self, pid, addr):
        tstate = self.tracees[pid]
        pr = tstate.pop("pending_read") or {}
        value = None
        if pr.get("buf") is not None:
            try:
                value = struct.unpack("<I", read_mem(pid, pr["buf"], 4))[0]
            except OSError:
                value = None
        self.xfer_n += 1
        self.rec({
            "t": "xfer", "pid": pid, "pid_seq": self._pid_seq_next(pid),
            "xfer_index": self.xfer_n, "dir": "read", "fd": pr.get("fd"),
            "value": value, "hex": f"{value:08x}" if value is not None else None,
            "return_addr": hex(addr),
        })
        self.arm_step_over(pid, addr, persist=False)

    def handle_stop(self, pid, status):
        sig = wstopsig(status)
        ev = ptrace_event(status)
        dbg("handle_stop", pid, f"sig={sig}", f"ev={ev}")

        if sig == SIGTRAP and ev == PTRACE_EVENT_FORK:
            msg = ctypes.c_ulong(0)
            ptrace(PTRACE_GETEVENTMSG, pid, 0, ctypes.byref(msg))
            child = msg.value
            dbg("FORK event parent", pid, "child", child)
            if self.child_pid is None:
                self.child_pid = child
            self.rec({"t": "proc", "pid": pid, "pid_seq": self._pid_seq_next(pid),
                      "what": "fork", "child_pid": child})
            # 消费新子进程的首次停止，再装断点并放行
            try:
                cpid, cstat = os.waitpid(child, WALL_WAIT)
                if cpid == child and wifstopped(cstat):
                    pass
            except ChildProcessError:
                pass
            self.init_tracee(child)
            self.alive += 1
            ptrace(PTRACE_CONT, child, 0, 0)
            ptrace(PTRACE_CONT, pid, 0, 0)
            return

        if sig != SIGTRAP:
            # 其他信号停止（如组停止）：不注入信号直接继续
            ptrace(PTRACE_CONT, pid, 0, 0)
            return

        tstate = self.tracees.get(pid)
        regs = get_regs(pid)

        # 单步完成停止
        if tstate is not None and tstate.get("step"):
            persist, addr = tstate["step"]
            dbg("step-complete", pid, "was", persist, hex(addr),
                "rip_now", hex(regs.rip))
            tstate["step"] = None
            if persist:
                self.reinsert_bp(pid, addr)
            else:
                self.bps.get(pid, {}).pop(addr, None)
            ptrace(PTRACE_CONT, pid, 0, 0)
            dbg("step-complete", pid, "continued")
            return

        bp_addr = regs.rip - 1
        bp = self.bps.get(pid, {}).get(bp_addr)
        dbg("trap", pid, "rip", hex(regs.rip), "bp_addr", hex(bp_addr),
            "known", bp["kind"] if bp else None,
            "step", tstate.get("step") if tstate else None)
        if bp is None:
            # 防御性：未知 SIGTRAP（如 exec 停止）——确保断点已装后放行
            if pid not in self.tracees:
                self.init_tracee(pid)
            ptrace(PTRACE_CONT, pid, 0, 0)
            return

        if bp["kind"] == "tick":
            self.on_tick(pid)
            self.arm_step_over(pid, bp_addr, persist=True)
        elif bp["kind"] == "xfer":
            self.on_xfer_entry(pid, regs)
        elif bp["kind"] == "ret":
            self.on_ret_bp(pid, bp_addr)
        else:
            self.arm_step_over(pid, bp_addr, persist=not bp["once"])

    # ------------------------------------------------------------ 主流程
    def run(self):
        with open(self.elf_path, "rb") as f:
            elf_bytes = f.read()
        sha = hashlib.sha256(elf_bytes).hexdigest()

        cap_r, cap_w = os.pipe()
        root = os.fork()
        if root == 0:
            # 子进程：把被追踪程序的 stdout 接到采集管道，然后 ptrace me + exec
            os.close(cap_r)
            os.dup2(cap_w, 1)
            if cap_w != 1:
                os.close(cap_w)
            ptrace(PTRACE_TRACEME, 0, 0, 0)
            os.execve(self.elf_path, [self.elf_path, self.mode],
                      {**os.environ, "LAB05_RUN_ID": self.run_id})
            os._exit(127)

        os.close(cap_w)
        self.root_pid = root
        self.start_ns = time.monotonic_ns()

        # 等待 root 的 exec 后首次 SIGTRAP
        _, status = os.waitpid(root, 0)
        if not wifstopped(status) or wstopsig(status) != SIGTRAP:
            raise RuntimeError(f"root 首次停止异常: status={status:#x}")
        self.init_tracee(root, is_root=True)
        self.alive = 1
        ptrace(PTRACE_CONT, root, 0, 0)
        dbg("root", root, "continued after exec stop")

        def _watchdog(signum, frame):
            dbg("WATCHDOG fired; tracees=", list(self.tracees),
                "bps=", {p: list(v) for p, v in self.bps.items()},
                "alive=", self.alive, "seq=", self.seq)
            raise TimeoutError(f"run {self.run_id} 追踪看门狗超时")
        signal.signal(signal.SIGALRM, _watchdog)
        signal.alarm(20)

        deadline = time.monotonic() + 30
        while self.alive > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"run {self.run_id} 追踪超时，alive={self.alive} "
                                   f"tracees={list(self.tracees)}")
            try:
                pid, status = os.waitpid(-1, WALL_WAIT)
            except InterruptedError:
                continue
            if pid == 0:
                continue
            dbg("wait", pid, hex(status), "exited" if wifexited(status) else
                ("signaled" if wifsignaled(status) else
                 f"stopped sig={wstopsig(status)} ev={ptrace_event(status)}"))
            if wifexited(status):
                code = wexitstatus(status)
                self.rec({"t": "proc", "pid": pid,
                          "pid_seq": self._pid_seq_next(pid),
                          "what": "exit", "code": code})
                self.tracees.pop(pid, None)
                self.bps.pop(pid, None)
                self.alive -= 1
                dbg("exit", pid, "code", code, "alive", self.alive)
            elif wifsignaled(status):
                sig = wtermsig(status)
                self.rec({"t": "proc", "pid": pid,
                          "pid_seq": self._pid_seq_next(pid),
                          "what": "signal-death", "signal": sig})
                self.tracees.pop(pid, None)
                self.bps.pop(pid, None)
                self.alive -= 1
            elif wifstopped(status):
                self.handle_stop(pid, status)
            else:
                # 其它 wait 状态（continue 等），忽略
                pass
        signal.alarm(0)

        self.end_ns = time.monotonic_ns()
        # 读取被追踪程序 stdout（“trial ended”）；所有 tracee 已退出，写端应已关闭
        chunks = []
        drain_deadline = time.monotonic() + 3
        while time.monotonic() < drain_deadline:
            rlist, _, _ = select.select([cap_r], [], [], 0.5)
            if not rlist:
                break
            try:
                chunk = os.read(cap_r, 65536)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        self.terminal = b"".join(chunks)
        os.close(cap_r)

        exits = [r for r in self.records if r.get("t") == "proc" and r.get("what") == "exit"]
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "argv": [self.elf_path, self.mode],
            "nonce": hashlib.sha256(f"{self.run_id}:{self.start_ns}:{os.urandom(8).hex()}".encode()).hexdigest()[:16],
            "started_monotonic_ns": self.start_ns,
            "wall_ms": round((self.end_ns - self.start_ns) / 1e6, 3),
            "elf": {"path": self.elf_path, "sha256": sha, "size": len(elf_bytes),
                    "tick_addr": hex(TICK_ADDR), "current_addr": hex(CURRENT_ADDR),
                    "xfer_addr": hex(XFER_ADDR)},
            "pids": {"root_parent_controller": self.root_pid,
                     "forked_child_controller": self.child_pid},
            "terminal_stdout": self.terminal.decode("utf-8", "replace"),
            "counts": {"ticks": self.tick_n, "xfers": self.xfer_n,
                       "events": len(self.records)},
            "records": self.records,
        }


def main():
    ap = argparse.ArgumentParser(description="采集 lab-05 三档运行的动态现场证据")
    ap.add_argument("--elf", default="/workspace/.task-inputs/lab-05.elf")
    ap.add_argument("--out", default="/workspace/evidence/lab05-evidence.json")
    ap.add_argument("--modes", nargs="+", default=["normal", "edge", "early"])
    ap.add_argument("--max-bytes", type=int, default=48 * 1024)
    args = ap.parse_args()

    if not os.path.isfile(args.elf):
        print(f"ELF 不存在: {args.elf}", file=sys.stderr)
        return 2

    bundle = {
        "schema": "lab05-evidence/1",
        "description": "lab-05 两台仓门控制器交接现场证据；每个 run 为一次独立运行，箱号命名空间互不跨 run",
        "collector": "tools/lab05_collect.py (stdlib ctypes ptrace)",
        "enum_action": ACTION_NAMES,
        "observation_layout": ["station", "phase", "local_id@id", "run_epoch@epoch",
                               "action", "sample"],
        "budget_bytes": args.max_bytes,
        "runs": [],
    }

    for i, mode in enumerate(args.modes, 1):
        run_id = f"run{i}-{mode}"
        print(f"[collect] {run_id}: 启动独立追踪 ...", file=sys.stderr, flush=True)
        session = RunTrace(args.elf, mode, run_id)
        run = session.run()
        bundle["runs"].append(run)
        ticks = [r for r in run["records"] if r["t"] == "tick"]
        ids = sorted({t["observation"]["sample"] for t in ticks
                      if t["observation"]["action"] in (1, 2) and t["observation"]["epoch"] == 0})
        print(f"[collect] {run_id}: ticks={run['counts']['ticks']} "
              f"xfers={run['counts']['xfers']} terminal={run['terminal_stdout']!r} "
              f"epoch0_samples={ids}", file=sys.stderr, flush=True)

    data = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > args.max_bytes:
        print(f"[collect] 证据 {len(data)} B 超过 {args.max_bytes} B 上限", file=sys.stderr)
        return 3

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, args.out)
    print(f"[collect] 写入 {args.out} ({len(data)} / {args.max_bytes} B, "
          f"剩余 {args.max_bytes - len(data)} B)", file=sys.stderr)
    print(json.dumps({"evidence": args.out, "bytes": len(data),
                      "limit": args.max_bytes, "runs": len(bundle["runs"])},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
