// probe408 — exact probe372 burst shape (K=1200, a=1897) with non-blocking
// poll, no holders/gate. Confirms whether the environment still yields a
// backlog at the proven size.
const SYS = { kqueue: 362, kevent: 363, close: 6, socket: 97, nanosleep: 240, poll: 209 };
const K = 1200, M = 64, BASE_NS = 100000, A_FIXED = 1897;
const P408_BIG = 129;
let ch = 0, tsArr = 0, chOri = 0, evbuf = 0, tsLong = 0;
let sleep20 = 0, tsZero = 0, pbig = 0;
let kqA = -1, kqC = -1, kqD = -1;
let basePoll = -2, armC = -2, closeC = -2, armD = -2, pollD = -2;
function setTs(addr, sec, frac) { write64(addr, BigInt(sec)); write64(addr + 8, frac); }
function frac64(ns) {
  const n = BigInt(Math.max(1, Math.round(ns)));
  return (n << 64n) / 1000000000n;
}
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
function fillBurst() {
  for (let i = 0; i < K; i++) {
    let d = BASE_NS + (K - 1 - i) * A_FIXED;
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
  for (let i = 0; i < P408_BIG; i++) {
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
  sleep20 = malloc(16); tsZero = malloc(16);
  pbig = malloc(P408_BIG * 8);
  write64(sleep20, 0n); write64(sleep20 + 8, 20000000n);
  write64(tsZero, 0n); write64(tsZero + 8, 0n);
  setTs(tsLong, 99, 0n);
  globalThis.POC_ROUNDS = 4;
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
    buildBig();
    return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P408_BIG, 0], tag: 'basePoll' },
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
  return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P408_BIG, 0], tag: 'late' },
          { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  if (R === 0) { kqA = num(v[1]); kqC = num(v[2]); kqD = num(v[3]); return false; }
  if (R === 1) { basePoll = num(v[1]); beacon('P408CAL', `base=${basePoll}|K=${K}|a=${A_FIXED}`); return false; }
  if (R === 2) {
    armC = num(v[1]); closeC = num(v[2]); armD = num(v[3]); pollD = num(v[5]);
    beacon('P408B', `armC=${armC}|close=${closeC}|armD=${armD}|pollD=${pollD}`);
    return false;
  }
  beacon('P408LATE', `late=${num(v[1])}`);
  return false;
}
function poc_finish() {
  beacon('P408', `K=${K}|a=${A_FIXED}|base=${basePoll}|armC=${armC}|close=${closeC}|armD=${armD}|pollD=${pollD}`);
}
