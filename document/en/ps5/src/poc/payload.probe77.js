// Benign blockpool map: open a pool, mmap its fd at a 64K-aligned address,
// then blockpool_map one 64K block (type 0, flags 0). No OOB yet.
const MAP_ADDR = 0x4200000000;

function poc_run() {
  const b = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  return [
    { address: b + 0x1ba70, args: [0], tag: 'bp_open' },
    { address: b + 0x1d450, args: [MAP_ADDR, 0x10000, 3, 0x11, 7, 0], tag: 'mmap_pool' },
    { address: b + 0x1b810, args: [MAP_ADDR, 0x10000, 0, 0, 0], tag: 'bp_map' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
