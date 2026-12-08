// probe343 — dmem alloc with the correct 0x28-byte argument.
// Working form per device_gates: {hint u64=0, limit u64=0, size u32=0x4000,
// align u32=0x4000, type u32=0} issued on /dev/dmem0 -> returns the DMEM
// address (0x2000428000 class), "installs no PTE".
// R0: open /dev/dmem0
// R1: ioctl(0xc0288011, buf) -> return/errno + the buffer words
globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;
let P = 0, b = 0;
let dfd = -1, ar = -2, ae = -9, w0 = 0, w4 = 0, w8 = 0, wc = 0, w10 = 0;
function poc_prepare() {
  const s = '/dev/dmem0'; P = malloc(24);
  for (let i = 0; i < s.length; i++) write8(P + i, s.charCodeAt(i));
  write8(P + s.length, 0);
  b = malloc(0x40);
  for (let i = 0; i < 0x40; i++) write8(b + i, 0);
  write32(b + 0x10, 0x4000);  // size
  write32(b + 0x14, 0x4000);  // align
  write32(b + 0x18, 0);       // type
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R === 0) return [{ rax: 5, address: t.syscall_wrapper, args: [P, 2], tag: 'open_dmem0' }, { address: t.errno_fn, args: [], tag: 'errno' }];
  return [{ rax: 54, address: t.syscall_wrapper, args: [dfd, 0xc0288011, b], tag: 'alloc' }, { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  if (R === 0) { if (v[1] !== null) dfd = Number(BigInt.asIntN(64, v[1])); return false; }
  if (v[1] !== null) ar = Number(BigInt.asIntN(64, v[1]));
  try {
    ae = read_uint32(read_memory(Number(BigInt.asIntN(64, v[2])), 4, 'e'), 0);
    w0 = read_uint32(read_memory(b, 4, 'b'), 0);
    w4 = read_uint32(read_memory(b + 4, 4, 'b'), 0);
    w8 = read_uint32(read_memory(b + 8, 4, 'b'), 0);
    wc = read_uint32(read_memory(b + 0xc, 4, 'b'), 0);
    w10 = read_uint32(read_memory(b + 0x10, 4, 'b'), 0);
  } catch (x) {}
  return true;
}
function poc_finish() {
  const h = (x) => '0x' + (x >>> 0).toString(16);
  beacon('P343', `fd=${dfd}|alloc=0x${(ar>>>0).toString(16)}/e${ae}|buf=${h(w0)},${h(w4)},${h(w8)},${h(wc)},${h(w10)}`);
}
