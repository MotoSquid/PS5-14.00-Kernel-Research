// Call the full libkernel _umtx_op wrapper (found via the ELF dynsym parser in
// boot.js) so errno is populated, then read errno.
function poc_run() {
  const key = malloc(8);
  const calls = [];
  const addr = globalThis.LIBKERNEL_UMTX;
  if (addr) {
    calls.push({ address: addr, args: [0, 25, 1, key, 0], tag: 'umtx_shm_creat_full' });
  } else {
    calls.push({
      rax: SYSCALL.umtx_op,
      address: native_context.targets.syscall_wrapper,
      args: [0, 25, 1, key, 0],
      tag: 'umtx_shm_creat_raw',
    });
  }
  calls.push({ address: native_context.targets.errno_fn, args: [], tag: 'errno' });
  return calls;
}
