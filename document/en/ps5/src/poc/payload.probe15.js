// Call the full libkernel _umtx_op stub (mov rax,454; syscall; errno path)
// found at RVA 0x1d740 in libkernel_web.sprx, then read errno.
function poc_run() {
  const key = malloc(8);
  const addr = native_context.targets.umtx_op_fn;
  if (!addr) return [];
  return [
    { address: addr, args: [0, 25, 1, key, 0], tag: 'umtx_shm_creat_full' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
