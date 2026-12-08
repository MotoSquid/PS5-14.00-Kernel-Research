// Find the blockpool fd by sweeping mmap fds 4..12 at distinct 64K-aligned
// addresses, then blockpool_map each. Return 0 on the blockpool mapping.
const BASE = 0x4200000000;
const STRIDE = 0x100000;

function poc_run() {
  const b = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => b + rva;
  const calls = [{ address: S(0x1ba70), args: [0], tag: 'bp_open' }];
  for (let i = 0; i < 9; i++) {
    const fd = 4 + i;
    calls.push({ address: S(0x1d450), args: [BASE + i * STRIDE, 0x10000, 3, 0x11, fd, 0], tag: 'm' + fd });
  }
  for (let i = 0; i < 9; i++) {
    const fd = 4 + i;
    calls.push({ address: S(0x1b810), args: [BASE + i * STRIDE, 0x10000, 0, 0, 0], tag: 'bpm' + fd });
  }
  calls.push({ address: native_context.targets.errno_fn, args: [], tag: 'errno' });
  return calls;
}
