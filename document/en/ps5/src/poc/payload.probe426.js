// probe426 — delayed aligned burst: fire all 1200 at T = arm_end + 5 ms,
// then close ~100 us after T.
//
// probe425 result (2026-12-04): n0=64 and n1=64 (both capped by the 64-entry
// poll buffer). The immediate poll already reads 64, so the burst fires DURING
// the ~2.8 ms arm and the single worker drains it concurrently. Any wait-based
// close after an unaligned burst is therefore useless: by close time the queue
// is empty.
//
// probe423/425 both used BASE=100 us, which puts the aligned fire instant at
// T = arm_end + ~98 us, i.e. just BEFORE the immediate close -> callout_stop
// cancels everything. probe372 won that ~100 us race by luck.
//
// This probe moves the common fire instant out to EXTRA=5 ms after arm end:
//   d_i = EXTRA + (K-1-i)*a     (a = measured arm cost per entry)
// so every callout is still pending when kevent() returns. We then sleep
// EXTRA+100 us, so close() runs AFTER all 1200 tasks are queued but before the
// worker can drain the tail. kqueue_close unlocks before each f_detach and
// f_detach re-locks the same kqueue mutex the worker's f_event needs, so close
// and the worker alternate per knote and the tail survives.
//
// After close we free one extra zone-128 callout (close of a 1-timer kqueue).
// That fills the 125-deep quarantine and forces a dump of the LAST 125 freed
// callouts into the allocatable stock, so armD's first allocations reclaim the
// tail (the tasks most likely still queued).
//
// Oracle: poll kqD with nevents=K using ch as the event buffer, so the count is
// not capped at 64.
//
// Rounds: 0 create | 1 calibrate D_arm/D_close + arm flush kq | 2 delayed burst
//         + close + flush + armD | 3 poll @500 ms | 4 poll @2 s
const SYS = { kqueue: 362, kevent: 363, close: 6, clock_gettime: 232, nanosleep: 240 };
const CLOCK_MONOTONIC = 4;
const K = 1200, ARM_D = 128;
const EXTRA_NS = 5000000;        // common fire instant: arm_end + 5 ms
const WAKE_NS = 5100000;         // wake 100 us after T
const CAL_NS = 99000000000;      // 99 s, calibration/flush timers
let ch = 0, tsArr = 0, chOri = 0, tsLong = 0, clk0 = 0, clk1 = 0, clk2 = 0;
let sleepWake = 0, sleep500 = 0, sleep2s = 0, tsZero = 0;
let kqA = -1, kqC = -1, kqD = -1, kqF = -1;
let calArm = -2, calClose = -2, armF = -2, aNs = 1000, dArm = -1, dClose = -1, calOk = -1;
let armA = -2, waitA = -2, clsA = -2, clsF = -2, armD = -2;
let n1 = -2, n2 = -2, ident = -1, flags = 0, dat = 0;
function frac64(ns) {
  const n = BigInt(Math.max(1, Math.round(ns)));
  return (n << 64n) / 1000000000n;   // 128-bit fixed point: 2^64 == 1 s
}
function setTs(addr, sec, frac) { write64(addr, BigInt(sec)); write64(addr + 8, frac); }
function fillkev(base, count, ident0, tsAddr) {
  for (let i = 0; i < count; i++) {
    const b = base + i * 0x20;
    write64(b, BigInt(ident0 + i) & 0x7fffffffn);
    write32(b + 8, 0x0011fff1); // filter -15, EV_ADD|EV_ONESHOT
    write32(b + 0xc, 0);
    write64(b + 0x10, tsAddr);
    write64(b + 0x18, 0n);
  }
}
function poc_prepare() {
  ch = malloc(K * 0x20);
  tsArr = malloc(K * 16);
  chOri = malloc(ARM_D * 0x20);
  tsLong = malloc(16); clk0 = malloc(16); clk1 = malloc(16); clk2 = malloc(16);
  sleepWake = malloc(16); sleep500 = malloc(16); sleep2s = malloc(16); tsZero = malloc(16);
  setTs(tsLong, 99, 0n);
  write64(sleepWake, 0n); write64(sleepWake + 8, BigInt(WAKE_NS));
  write64(sleep500, 0n); write64(sleep500 + 8, 500000000n);
  write64(sleep2s, 2n); write64(sleep2s + 8, 0n);
  write64(tsZero, 0n); write64(tsZero + 8, 0n);
  globalThis.POC_ROUNDS = 5;
  globalThis.PROBE_OUTPUTS = [];
}
function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  if (R === 0) return [
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqueueA' },
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqueueC' },
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqueueD' },
    { rax: SYS.kqueue, address: t.syscall_wrapper, args: [], tag: 'kqueueF' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
  if (R === 1) {
    fillkev(ch, K, 0x1000, tsLong);   // all 1200 share the 99 s calibration timer
    return [
      { rax: SYS.clock_gettime, address: t.syscall_wrapper, args: [CLOCK_MONOTONIC, clk0], tag: 'clk0' },
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqC, ch, K, 0, 0, 0], tag: 'calArm' },
      { rax: SYS.clock_gettime, address: t.syscall_wrapper, args: [CLOCK_MONOTONIC, clk1], tag: 'clk1' },
      { rax: SYS.close, address: t.syscall_wrapper, args: [kqC], tag: 'calClose' },
      { rax: SYS.clock_gettime, address: t.syscall_wrapper, args: [CLOCK_MONOTONIC, clk2], tag: 'clk2' },
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqF, ch, 1, 0, 0, 0], tag: 'armF' },
      { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  if (R === 2) {
    const a = Math.max(1, Math.round(aNs));
    for (let i = 0; i < K; i++) {
      let d = EXTRA_NS + (K - 1 - i) * a;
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
    fillkev(chOri, ARM_D, 0x7000, tsLong);
    return [
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqA, ch, K, 0, 0, 0], tag: 'armA' },
      { rax: SYS.nanosleep, address: t.syscall_wrapper, args: [sleepWake, 0], tag: 'waitA' },
      { rax: SYS.close, address: t.syscall_wrapper, args: [kqA], tag: 'closeA' },
      { rax: SYS.close, address: t.syscall_wrapper, args: [kqF], tag: 'closeF' },
      { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqD, chOri, ARM_D, 0, 0, 0], tag: 'armD' },
      { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  if (R === 3) return [
    { rax: SYS.nanosleep, address: t.syscall_wrapper, args: [sleep500, 0], tag: 'wait500' },
    { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqD, 0, 0, ch, K, tsZero], tag: 'poll500' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
  return [
    { rax: SYS.nanosleep, address: t.syscall_wrapper, args: [sleep2s, 0], tag: 'wait2s' },
    { rax: SYS.kevent, address: t.syscall_wrapper, args: [kqD, 0, 0, ch, K, tsZero], tag: 'poll2s' },
    { address: t.errno_fn, args: [], tag: 'errno' }];
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  if (R === 0) {
    kqA = num(v[1]); kqC = num(v[2]); kqD = num(v[3]); kqF = num(v[4]);
    return false;
  }
  if (R === 1) {
    calArm = num(v[2]); calClose = num(v[4]); armF = num(v[6]);
    try {
      const s0 = Number(BigInt.asUintN(64, read64(clk0)));
      const n0 = Number(BigInt.asUintN(64, read64(clk0 + 8)));
      const s1 = Number(BigInt.asUintN(64, read64(clk1)));
      const n1v = Number(BigInt.asUintN(64, read64(clk1 + 8)));
      const s2 = Number(BigInt.asUintN(64, read64(clk2)));
      const n2v = Number(BigInt.asUintN(64, read64(clk2 + 8)));
      const dt = (s1 - s0) * 1e9 + (n1v - n0);
      const dc = (s2 - s1) * 1e9 + (n2v - n1v);
      if (dt > 0 && dt < 1e9) { aNs = dt / K; dArm = dt; calOk = 1; } else { calOk = 0; }
      if (dc >= 0 && dc < 1e9) dClose = dc;
    } catch (x) { calOk = -1; }
    beacon('P426CAL', `arm=${calArm}|close=${calClose}|ok=${calOk}|a=${aNs.toFixed(2)}ns|D=${dArm}|DC=${dClose}|armF=${armF}`);
    return false;
  }
  if (R === 2) {
    armA = num(v[1]); waitA = num(v[2]); clsA = num(v[3]); clsF = num(v[4]); armD = num(v[5]);
    beacon('P426B', `armA=${armA}|wait=${waitA}|closeA=${clsA}|closeF=${clsF}|armD=${armD}|K=${K}|D=${ARM_D}`);
    return false;
  }
  const nv = num(v[2]);
  if (R === 3) n1 = nv; else n2 = nv;
  if (nv > 0) {
    const parts = [];
    const lim = Math.min(nv, 8);
    for (let k = 0; k < lim; k++) {
      try {
        const b = ch + k * 0x20;
        const id = read_uint32(read_memory(b, 4, 'c'), 0);
        const fl = read_uint32(read_memory(b + 8, 4, 'c'), 0);
        const da = read_uint32(read_memory(b + 0x10, 4, 'c'), 0);
        parts.push(`0x${id.toString(16)}/${fl.toString(16)}/${da}`);
      } catch (x) { parts.push('?'); }
    }
    beacon(`P426EV${R}`, `n=${nv}|` + parts.join(','));
    try {
      ident = read_uint32(read_memory(ch, 4, 'c'), 0);
      flags = read_uint32(read_memory(ch + 8, 4, 'c'), 0);
      dat = read_uint32(read_memory(ch + 0x10, 4, 'c'), 0);
    } catch (x) {}
  }
  beacon(`P426POLL${R}`, `n=${nv}`);
  return false;
}
function poc_finish() {
  beacon('P426', `kq=${kqA},${kqC},${kqD},${kqF}|cal=${calArm},${calClose},${calOk}|a=${aNs.toFixed(1)}ns|D=${dArm}|DC=${dClose}|armF=${armF}|main=${armA},${waitA},${clsA},${clsF},${armD}|poll=${n1}/${n2}|ev=${ident}/${flags}/${dat}`);
}
