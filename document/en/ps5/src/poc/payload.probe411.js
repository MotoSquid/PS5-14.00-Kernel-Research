// probe411 — measured-a multiplier sweep (window.P41_K) — exact probe372 sequence: uniform calibration (200us deadlines,
// no offset) then the spread burst, armD, and a NON-blocking poll.
// This isolates whether the calibration is what made the 64/64 boots work.
const SYS = { kqueue: 362, kevent: 363, close: 6, clock_gettime: 232, socket: 97, nanosleep: 240, poll: 209 };
const K = 1200, M = 64, BASE_NS = 100000, CAL_NS = 200000;
const P411_KMUL = (typeof window.P41_K === 'number' ? window.P41_K : 1.0);
const P411_BIG = 129;
let ch = 0, tsArr = 0, chOri = 0, evbuf = 0, tsLong = 0;
let clk0 = 0, clk1 = 0, sleep20 = 0, tsZero = 0, pbig = 0;
let kqA = -1, kqC = -1, kqD = -1;
let aNs = 1000, basePoll = -2, armC = -2, closeC = -2, armD = -2, pollD = -2, calArm = -2;
function frac64(ns) {
  const n = BigInt(Math.max(1, Math.round(ns)));
  return (n << 64n) / 1000000000n;
}
function setTs(addr, sec, frac) { write64(addr, BigInt(sec)); write64(addr + 8, frac); }
function fillkev(base, count, ident0, tsAddr) {
  for (let i = 0; i < count; i++) {
    const b = base + i * 0x20;
    write64(b, BigInt(ident0 + i) & 0x7fffffffn);
    write32(b + 8, 0x0011fff1);
    write32(b + 0xc, 0);
    write64(b + 0x10, tsAddr);
    write64(b + 0x18, 0n);
  }
}
function fillCalib() {
  for (let i = 0; i < K; i++) setTs(tsArr + i * 16, 0, frac64(CAL_NS));
  fillkev(ch, K, 0x1000, 0);
  for (let i = 0; i < K; i++) write64(ch + i * 0x20 + 0x10, tsArr + i * 16);
}
function fillBurst() {
  const a = Math.max(1, Math.round(aNs));
  for (let i = 0; i < K; i++) {
    let d = BASE_NS + (K - 1 - i) * a;
    if (d > 900000000) d = 900000000;
    setTs(tsArr + i * 16, 0, frac64(d));
  }
  for (let i = 0; i < K; i++) {
    const b = ch + i * 0x20;
    write64(b, BigInt(0x1000 + i) & 0x7fffffffn);
    write32(b + 8, 0x0011fff1);
    write32(b + 0xc, 0);
    write64(b + 0x10, tsArr + i * 16);
    write64(b + 0x18, 0n);
  }
}
function buildBig() {
  for (let i = 0; i < P411_BIG; i++) {
    write32(pbig + i * 8, 0xffffffff);
    write32(pbig + i * 8 + 4, 0);
  }
}
function poc_prepare() {
  ch = malloc(K * 0x20);
  tsArr = malloc(K * 16);
  chOri = malloc(M * 0x20);
  evbuf = malloc(M * 0x20);
  tsLong = malloc(16);
  clk0 = malloc(16); clk1 = malloc(16);
  sleep20 = malloc(16); tsZero = malloc(16);
  pbig = malloc(P411_BIG * 8);
  write64(sleep20, 0n); write64(sleep20 + 8, 20000000n);
  write64(tsZero, 0n); write64(tsZero + 8, 0n);
  setTs(tsLong, 99, 0n);
  globalThis.POC_ROUNDS = 5;
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R === 0) return [
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqA' },
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqC' },
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqD' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
  if (R === 1) {
    fillCalib();
    return [
      { rax: SYS.clock_gettime, address: t.syscall_wrapper, args: [4, clk0], tag: 'clk0' },
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqA, ch, K, 0, 0, 0], tag: 'calArm' },
      { rax: SYS.clock_gettime, address: t.syscall_wrapper, args: [4, clk1], tag: 'clk1' },
      { rax: SYS.close, address: t.syscall_wrapper, args: [kqA], tag: 'calClose' },
      { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  if (R === 2) {
    fillBurst(); fillkev(chOri, M, 0x7000, tsLong);
    return [
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqC, ch, K, 0, 0, 0], tag: 'armC' },
      { rax: SYS.close, address: t.syscall_wrapper, args: [kqC], tag: 'closeC' },
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqD, chOri, M, 0, 0, 0], tag: 'armD' },
      { rax: SYS.nanosleep, address: t.syscall_wrapper, args: [sleep20, 0], tag: 'sleep' },
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqD, 0, 0, evbuf, M, tsZero], tag: 'pollD' },
      { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  if (R === 3) {
    buildBig();
    return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P411_BIG, 0], tag: 'post' },
            { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P411_BIG, 0], tag: 'late' },
          { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  if (R === 0) { kqA = num(v[1]); kqC = num(v[2]); kqD = num(v[3]); return false; }
  if (R === 1) {
    calArm = num(v[2]);
    try {
      const s0 = Number(BigInt.asUintN(64, read64(clk0)));
      const n0 = Number(BigInt.asUintN(64, read64(clk0 + 8)));
      const s1 = Number(BigInt.asUintN(64, read64(clk1)));
      const n1 = Number(BigInt.asUintN(64, read64(clk1 + 8)));
      const dt = (s1 - s0) * 1e9 + (n1 - n0);
      if (dt > 0 && dt < 1e9) aNs = (dt / K) * P411_KMUL;
    } catch (x) {}
    beacon('P411CAL', `calArm=${calArm}|a=${aNs.toFixed(2)}ns|kmul=${P411_KMUL}`);
    return false;
  }
  if (R === 2) {
    armC = num(v[1]); closeC = num(v[2]); armD = num(v[3]); pollD = num(v[5]);
    beacon('P411B', `armC=${armC}|close=${closeC}|armD=${armD}|pollD=${pollD}`);
    return false;
  }
  if (R === 3) { basePoll = num(v[1]); beacon('P411POST', `post=${basePoll}`); return false; }
  return false;
}
function poc_finish() {
  beacon('P411', `a=${aNs.toFixed(1)}|kmul=${P411_KMUL}|armC=${armC}|close=${closeC}|armD=${armD}|pollD=${pollD}|post=${basePoll}`);
}
