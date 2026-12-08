#!/usr/bin/env python3
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
D = open('./dump/kernel_1400/kernel_1400.elf','rb').read()
BASE = 0xffffffff80210000
def off(va): return va - BASE + 0x10000
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
def dis(va, n=64, start=None):
    if start: va = start
    o = off(va)
    for i in md.disasm(D[o:o+n], va):
        print('%016x  %-24s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
def dis_n(va, count=300):
    o = off(va)
    c=0
    for i in md.disasm(D[o:o+count*8], va):
        print('%016x  %-24s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        c+=1
        if c>=count: break
if __name__=='__main__':
    va = int(sys.argv[1],16)
    n = int(sys.argv[2],0) if len(sys.argv)>2 else 64
    dis_n(va, n)
