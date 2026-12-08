// Positive thr_new test: the new thread calls thr_self(tid_ptr) and exits.
// We read tid_ptr after the chain; a nonzero TID proves thread creation even
// if thr_new's return/errno is ambiguous.
function poc_run() {
  const base = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const fixed = 0x300000000;
  const param = malloc(0x80);
  const tid = malloc(8);
  const ts = malloc(0x10);
  write64(ts, 0);          // tv_sec
  write64(ts + 8, 20000000); // tv_nsec = 20 ms

  write64(param + 0x00, base + 0x1c070); // thr_self stub (syscall 432)
  write64(param + 0x08, tid);
  write64(param + 0x10, fixed);
  write64(param + 0x18, 0x4000);
  write64(param + 0x20, 0);
  write64(param + 0x28, 0);
  write64(param + 0x30, 0);
  write64(param + 0x38, 0);
  write32(param + 0x40, 0);
  write64(param + 0x48, 0);
  write64(param + 0x50, 0);
  write64(param + 0x58, 0);

  globalThis.PROBE_OUTPUTS = [{ tag: 'thread_tid', addr: tid, length: 8 }];

  return [
    {
      rax: SYSCALL.mmap,
      address: native_context.targets.syscall_wrapper,
      args: [fixed, 0x4000, PROT_READ | PROT_WRITE, 0x1012, -1, 0],
      tag: 'mmap_thread_stack',
    },
    { address: base + 0x1d470, args: [param, 0x80], tag: 'thr_new_self' },
    { rax: SYSCALL.nanosleep, address: native_context.targets.syscall_wrapper, args: [ts, 0], tag: 'nanosleep_20ms' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
