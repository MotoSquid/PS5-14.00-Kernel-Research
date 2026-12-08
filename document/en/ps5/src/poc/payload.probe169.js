// probe169 — blockpool mapping via mmap_dmem.
//
// probe166: blockpool_open(0) returned fd 5 (reachable, no cred check), but
// standard mmap(fd) returned EBADF: the bpool fd has no mmap capability.
//
// mmap_dmem (syscall 628, handler 0x80ce2a90) is the Sony dmem mapping path:
//   mmap_dmem(addr, len, fd, flags, prot, offset)
// It checks the fd with FUN_805cbcf0(fd, proc), maps through FUN_805d3e70
// with the process's dmem container (proc+0x5c4), and has three cred checks
// (808114f0/80811530/80811260).  If the fd is a blockpool fd, the resulting
// vm_map_entry has object type 0x0b -- the gate blockpool_map/unmap/move need.
//
// This probe: blockpool_open(0), then mmap_dmem(0, 0x4000, fd, MAP_SHARED=1,
// PROT_RW=3, 0) for fds 5..8.  A returned address means the blockpool lane is
// open; the errno shows which cred check (if any) denied it.
const P169_LEN = 0x4000;
const P169_FD_LO = 5;
const P169_FD_HI = 8;

function poc_run() {
  const t = native_context.targets;
  const b = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => b + rva;

  const BLOCKPOOL_OPEN = S(0x1ba70); // 653
  const MMAP_DMEM = S(0x1c800);      // 628

  const calls = [];
  calls.push({ address: BLOCKPOOL_OPEN, args: [0], tag: 'bpool' });
  for (let fd = P169_FD_LO; fd <= P169_FD_HI; fd++) {
    calls.push({
      address: MMAP_DMEM,
      args: [0, P169_LEN, fd, 1, 3, 0],
      tag: 'dmem' + fd,
    });
  }
  calls.push({ address: b + OFFSETS.lk_errno, args: [], tag: 'errno' });
  return calls;
}
