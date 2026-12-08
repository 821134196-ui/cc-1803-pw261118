import gdb, json, struct, sys

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set print thread-events off")
gdb.execute("set detach-on-fork off")
gdb.execute("set schedule-multiple on")
gdb.execute("set non-stop off")

CURRENT = 0x404080
NAMES = ["station", "phase", "id", "epoch", "action", "sample"]
count = {"n": 0}

class TickBP(gdb.Breakpoint):
    def __init__(self):
        super().__init__("*0x401620")
        self.silent = True
    def stop(self):
        try:
            inf = gdb.selected_inferior()
            pid = inf.pid
            data = bytes(inf.read_memory(CURRENT, 24))
            vals = struct.unpack("<6I", data)
            count["n"] += 1
            rec = {"seq": count["n"], "pid": pid, "inf": inf.num,
                   "tick": dict(zip(NAMES, vals))}
            print("TICKJSON " + json.dumps(rec, ensure_ascii=False), flush=True)
        except Exception as e:
            print("TICKERR " + repr(e), flush=True)
        return False

bp = TickBP()

gdb.events.exited.connect(lambda e: print("EXITEVT pid=%s code=%s" % (e.inferior.pid, e.exit_code), flush=True))
gdb.events.new_inferior.connect(lambda i: print("NEWINF pid=%s num=%s" % (i.pid, i.num), flush=True))

gdb.execute("run")
print("PROBE_DONE ticks=%d" % count["n"], flush=True)
gdb.execute("quit")
