#!/usr/bin/env python3
"""Disassemble libSceNKWebKit.sprx by module VA. off = VA + 0x4000 (segment 0).
usage: wk14.py VA [n] [--nohex]"""
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PATH = './dump/libSceNKWebKit.sprx'
D = open(PATH, 'rb').read()

def off(va):
    return va + 0x4000

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False

def dis(va, count=100, stop_at_ret=False):
    o = off(va)
    n = 0
    for i in md.disasm(D[o:o+20000], va):
        print('%08x  %-24s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        n += 1
        if n >= count:
            break
        if stop_at_ret and i.mnemonic in ('ret', 'ud2'):
            break

if __name__ == '__main__':
    va = int(sys.argv[1], 16)
    count = int(sys.argv[2], 0) if len(sys.argv) > 2 else 100
    dis(va, count)
