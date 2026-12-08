// probe342 — /dev/sce_zlib safe stage: open + job-lookup ioctl.
// open (0x80a98540) has no credential test; unit<2; per-unit DMA state.
// R0: open("/dev/sce_zlib", O_RDWR)
// R1: ioctl 0xc0305a02 (job lookup; handle 0 -> EINVAL is expected and safe)
//     this proves the handler dispatch works without starting any DMA.
globalThis.POC_ROUNDS = 2;
globalThis.POC_QUIET = false;
let P = 0, buf = 0;
let zfd = -1, lr = -2, le = -9, w0 = 0, w4 = 0, w8 = 0, wc = 0;
function poc_prepare() {
  const s = '/dev/sce_zlib'; P = malloc(24);
  for (let i = 0; i < s.length; i++) write8(P + i, s.charCodeAt(i));
  write8(P + s.length, 0);
  buf = malloc(0x40);
  for (let i = 0; i < 0x40; i++) write8(buf + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R === 0) return [{ rax: 5, address: t.syscall_wrapper, args: [P, 2], tag: 'open_zlib' }, { address: t.errno_fn, args: [], tag: 'errno' }];
  return [{ rax: 54, address: t.syscall_wrapper, args: [zfd, 0xc0305a02, buf], tag: 'lookup' }, { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  if (R === 0) { if (v[1] !== null) zfd = Number(BigInt.asIntN(64, v[1])); return false; }
  if (v[1] !== null) lr = Number(BigInt.asIntN(64, v[1]));
  try {
    le = read_uint32(read_memory(Number(BigInt.asIntN(64, v[2])), 4, 'e'), 0);
    w0 = read_uint32(read_memory(buf, 4, 'b'), 0);
    w4 = read_uint32(read_memory(buf + 4, 4, 'b'), 0);
    w8 = read_uint32(read_memory(buf + 8, 4, 'b'), 0);
    wc = read_uint32(read_memory(buf + 0xc, 4, 'b'), 0);
  } catch (x) {}
  return true;
}
function poc_finish() {
  const h = (x) => '0x' + (x >>> 0).toString(16);
  beacon('P342', `zfd=${zfd}|lookup=0x${(lr>>>0).toString(16)}/e${le}|buf=${h(w0)},${h(w4)},${h(w8)},${h(wc)}`);
}
