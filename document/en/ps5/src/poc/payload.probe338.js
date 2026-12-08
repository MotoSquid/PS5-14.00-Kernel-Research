// probe338 — dmem lane: real /dev/dmem0 fd + mmap_dmem(628), and the GC dmem
// allocator 0xc0288011. The earlier mmap_dmem EPERM was with a blockpool fd.
// R0: open /dev/dmem0 (O_RDWR), open /dev/gc, errno
// R1: mmap_dmem(0, 0x4000, dmem_fd, MAP_SHARED=1, PROT_RW=3, 0) -> addr/errno
// R2: ioctl(gc, 0xc0288011, buf) -> return value and buf contents
// No memory access to the mapped range (offset 0 may be low physical/MMIO).
globalThis.POC_ROUNDS = 3;
globalThis.POC_QUIET = false;
let PD = 0, PG = 0, buf = 0;
let dmemFd = -1, gcFd = -1, mm = -2, mmErr = -9, al = -2, alErr = -9, b0 = 0, b4 = 0, b8 = 0;
function poc_prepare() {
  const s1 = '/dev/dmem0'; PD = malloc(24);
  for (let i = 0; i < s1.length; i++) write8(PD + i, s1.charCodeAt(i));
  write8(PD + s1.length, 0);
  const s2 = '/dev/gc'; PG = malloc(24);
  for (let i = 0; i < s2.length; i++) write8(PG + i, s2.charCodeAt(i));
  write8(PG + s2.length, 0);
  buf = malloc(0x40);
  for (let i = 0; i < 0x40; i++) write8(buf + i, 0);
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R === 0) return [
    { rax: 5, address: t.syscall_wrapper, args: [PD, 2], tag: 'open_dmem0' },
    { rax: 5, address: t.syscall_wrapper, args: [PG, 2], tag: 'open_gc' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
  if (R === 1) return [
    { rax: 628, address: t.syscall_wrapper, args: [0, 0x4000, dmemFd, 1, 3, 0], tag: 'mmap_dmem' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
  return [
    { rax: 54, address: t.syscall_wrapper, args: [gcFd, 0xc0288011, buf], tag: 'dmem_alloc' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  if (R === 0) {
    if (v[1] !== null) dmemFd = Number(BigInt.asIntN(64, v[1]));
    if (v[2] !== null) gcFd = Number(BigInt.asIntN(64, v[2]));
    return false;
  }
  if (R === 1) {
    if (v[1] !== null) mm = Number(BigInt.asIntN(64, v[1]));
    try { mmErr = read_uint32(read_memory(Number(BigInt.asIntN(64, v[2])), 4, 'e'), 0); } catch (x) { mmErr = -2; }
    // deliberately no access to the mapped range: offset 0 may be low physical/MMIO
    return false;
  }
  if (v[1] !== null) al = Number(BigInt.asIntN(64, v[1]));
  try {
    alErr = read_uint32(read_memory(Number(BigInt.asIntN(64, v[2])), 4, 'e'), 0);
    b0 = read_uint32(read_memory(buf, 4, 'b'), 0);
    b4 = read_uint32(read_memory(buf + 4, 4, 'b'), 0);
    b8 = read_uint32(read_memory(buf + 8, 4, 'b'), 0);
  } catch (x) {}
  return true;
}
function poc_finish() {
  const h = (x) => '0x' + (x >>> 0).toString(16);
  beacon('P338', `dmemFd=${dmemFd}|gcFd=${gcFd}|mmap=0x${(mm>>>0).toString(16)}|mmErr=${mmErr}|alloc=0x${(al>>>0).toString(16)}|alErr=${alErr}|b=${h(b0)},${h(b4)},${h(b8)}`);
}
