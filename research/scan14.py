#!/usr/bin/env python3
"""find call/jmp rel32 targets, and mov reg,[reg+disp32] with a given disp."""
import sys, struct
from capstone import *
D = open('./dump/kernel_1400/kernel_1400.elf','rb').read()
BASE = 0xffffffff80210000
TEXTOFF = 0x10000
TEXTLEN = 0xce0000
def va2off(va): return va - BASE + TEXTOFF
def off2va(o): return o - TEXTOFF + BASE
md = Cs(CS_ARCH_X86, CS_MODE_64)
def callers(target):
    res = []
    tb = target
    for o in range(TEXTOFF, TEXTOFF+TEXTLEN-5):
        if D[o] == 0xe8:
            rel = struct.unpack('<i', D[o+1:o+5])[0]
            if (off2va(o) + 5 + rel) & 0xffffffffffffffff == tb:
                res.append(off2va(o))
    return res
def disps(disp):
    """find 'mov r64, [r64+disp32]' (48/4c 8b ..) with the given disp32"""
    res = []
    for o in range(TEXTOFF, TEXTOFF+TEXTLEN-7):
        b = D[o]
        if b in (0x48, 0x49, 0x4c, 0x4d) and D[o+1] == 0x8b:
            modrm = D[o+2]
            if (modrm & 0xc7) == 0x80:  # mod=10 rm=0 => [reg+disp32]
                d = struct.unpack('<i', D[o+3:o+7])[0]
                if d == disp: res.append(off2va(o))
    return res
if __name__ == '__main__':
    what = sys.argv[1]
    if what == 'callers':
        for a in callers(int(sys.argv[2],16)): print(hex(a))
    elif what == 'disp':
        for a in disps(int(sys.argv[2],0)): print(hex(a))
