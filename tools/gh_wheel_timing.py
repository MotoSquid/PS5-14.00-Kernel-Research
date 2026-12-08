# gh_wheel_timing.py — decompile the Sony timer wheel wait/schedule path.
#
# PyGhidra (Python 3) script.  Open the PS5 14.00 kernel program
# (dump/kernel_1400/kernel_1400.elf, project "1400 Reverse Kernal") and run
# this with the PyGhidra interpreter from the Script Manager.
#
# Why: every EVFILT -15 timing question reduces to one function:
#   0x80e674b0 — the wait the Sony wheel thread calls with the delta to the
#   next deadline.  If the underlying sleepq/callout is high resolution
#   (C_ABSOLUTE / C_PRECISION_INFINITE), expiry is microsecond-accurate and the
#   exploit timing problem collapses to one sleep.  If it is tick-granular
#   (C_HARDCLOCK / hz), the deadline quantises to 1 ms and a getpid-sled
#   design is required.
# 0x80dc3280 (callout_reset_sbt_on) is decompiled to read how the flags are
# handled.  The rest are controls: wheel scheduler, cancel, callout, expiry
# task, taskqueue worker, plus the two CFI thunks inside the wait's CFI set.
#
# Output: plain C per target on the Ghidra console.
# @category PS5
# @runtime PyGhidra

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.cmd.function import CreateFunctionCmd

TARGETS = [
    ("wheel-wait",           "ffffffff80e674b0"),
    ("wait-thunk-a",         "ffffffff80479a78"),
    ("wait-thunk-b",         "ffffffff80479a80"),
    ("wheel-wakeup",         "ffffffff80e67560"),
    ("callout_reset_sbt_on", "ffffffff80dc3280"),
    ("sony_timer_schedule",  "ffffffff80cecc50"),
    ("sony_timer_cancel",    "ffffffff80cece10"),
    ("timer-callout",        "ffffffff8051f960"),
    ("expiry-task",          "ffffffff8051f980"),
    ("taskqueue-worker",     "ffffffff806f3860"),
]

# PyGhidra exposes the current program as `currentProgram`; some builds only
# provide it through the script state.
try:
    program = currentProgram
except NameError:
    program = state.getCurrentProgram()

af = program.getAddressFactory()
fm = program.getFunctionManager()
memory = program.getMemory()
monitor = ConsoleTaskMonitor()

decomp = DecompInterface()
decomp.openProgram(program)


def addr_of(hexstr):
    return af.getAddress(hexstr)


def read_u8(a):
    try:
        return memory.getByte(a) & 0xFF
    except Exception:
        return None


def follow_thunk(a):
    """If the bytes at a are `e9 rel32`, return the jump target, else None."""
    b0 = read_u8(a)
    if b0 is None or b0 != 0xE9:
        return None
    try:
        b = [read_u8(a.add(i)) for i in range(1, 5)]
        rel = b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)
        if rel & 0x80000000:
            rel -= 0x100000000
        return a.add(5 + rel)
    except Exception:
        return None


def ensure_function(a):
    func = fm.getFunctionContaining(a)
    if func is not None:
        return func
    try:
        DisassembleCommand(a, None, True).applyTo(program, monitor)
        CreateFunctionCmd(a).applyTo(program, monitor)
    except Exception as e:
        print("!! disassemble/create failed: %s" % e)
    return fm.getFunctionContaining(a)


def decompile_at(a, label):
    print("")
    print("=" * 78)
    print("[%s] %s" % (label, a))
    print("=" * 78)
    func = ensure_function(a)
    if func is None:
        print("!! no function at %s" % a)
        return
    print("function: %s  entry=%s" % (func.getName(), func.getEntryPoint()))
    tgt = follow_thunk(func.getEntryPoint())
    if tgt is not None:
        print("thunk -> %s" % tgt)
    res = None
    try:
        res = decomp.decompileFunction(func, 120, monitor)
        if res is None or not res.decompileCompleted():
            err = res.getErrorMessage() if res is not None else "no result"
            print("!! decompile failed: %s" % err)
            return
        print(res.getDecompiledFunction().getC())
    except Exception as e:
        print("!! exception: %s" % e)
    finally:
        if res is not None:
            try:
                res.dispose()
            except Exception:
                pass


def main():
    print("program: %s" % program.getName())
    for label, s in TARGETS:
        try:
            a = addr_of(s)
        except Exception as e:
            print("bad address %s: %s" % (s, e))
            continue
        decompile_at(a, label)
    decomp.dispose()
    print("\ndone")


main()
