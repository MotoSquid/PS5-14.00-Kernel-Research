// Is the dmem_container / mmap_dmem path (type-11 container) allowed?
function poc_run() {
  const b = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  return [
    { address: b + 0x1bd90, args: [0xffffffff], tag: 'dmc_noop' },
    { address: b + 0x1bd90, args: [0], tag: 'dmc_0' },
    { address: b + 0x1bd90, args: [1], tag: 'dmc_1' },
    { address: b + 0x1c800, args: [0, 0, 0, 0, 0, 0], tag: 'mmap_dmem0' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
