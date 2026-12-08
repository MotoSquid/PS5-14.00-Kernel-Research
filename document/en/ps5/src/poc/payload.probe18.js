// Safe thr_new probe: create one thread that immediately calls thr_exit.
//
// struct thr_param (0x80):
//   0x00 start_routine = libkernel thr_exit stub (RVA 0x1b6d0)
//   0x08 arg           = zeroed stage long (thr_exit state pointer)
//   0x10 stack_base    = 0x300000000
//   0x18 stack_size    = 0x4000
//   0x20 tls_base      = 0
//   0x28 tls_size      = 0
//   0x30 child_tid     = 0
//   0x38 parent_tid    = 0
//   0x40 flags         = 0
//   0x48 rtp           = 0
//   0x50 sp            = 0
//   0x58 exit_func     = 0
//   0x60 spare[4]      = 0
function poc_run() {
  const base = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const fixed = 0x300000000;
  const param = malloc(0x80);
  const state = malloc(8);
  write64(param + 0x00, base + 0x1b6d0); // thr_exit stub
  write64(param + 0x08, state);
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

  return [
    {
      rax: SYSCALL.mmap,
      address: native_context.targets.syscall_wrapper,
      args: [fixed, 0x4000, PROT_READ | PROT_WRITE, 0x1012, -1, 0], // PRIVATE|ANON|FIXED
      tag: 'mmap_thread_stack',
    },
    { address: base + 0x1d470, args: [param, 0x80], tag: 'thr_new_exit' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
