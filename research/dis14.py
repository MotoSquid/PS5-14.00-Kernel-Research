#!/usr/bin/env python3
"""Minimal 14.00 disassembler. usage: dis14.py VA [count] [--raw]"""
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
D = open('./dump/kernel_1400/kernel_1400.elf','rb').read()
BASE = 0xffffffff80210000
def off(va): return va - BASE + 0x10000
md = Cs(CS_ARCH_X86, CS_MODE_64)
def dis(va, count=80, maxbytes=4000):
    o = off(va)
    n = 0
    for i in md.disasm(D[o:o+maxbytes], va):
        print('%016x  %-22s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        n += 1
        if n >= count: break
if __name__ == '__main__':
    va = int(sys.argv[1], 16)
    count = int(sys.argv[2], 0) if len(sys.argv) > 2 else 80
    dis(va, count)
