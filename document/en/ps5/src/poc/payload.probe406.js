// probe406 — non-blocking pollD via zero timespec — helper-only diagnostic with sentinels + marker.
// Reproduces probe372's burst shape (K=1100, a=1897) in a helper thread:
//   marker -> armC(kqC) -> close(kqC) -> armD(kqD) -> sleep 20ms -> poll kqD
// Slots are pre-set to 0xdeadbeef, so an untouched slot proves the store was
// not reached. A leading marker store proves the chain executes at all.
const SYS = { kqueue: 362, kevent: 363, close: 6, socket: 97, nanosleep: 240, poll: 209 };
const K = 1100, M = 64, BASE_NS = 100000, A_FIXED = 1897;
const P406_BIG = 129, P406_VAL = 128, P406_SLIDE = 0x5e220000n;
let ch = 0, tsArr = 0, chOri = 0, evbuf = 0, tsLong = 0;
let sleep50 = 0, sleep20 = 0, parkTs = 0, tsZero = 0, pbig = 0;
let sMark = 0, sArmC = 0, sClose = 0, sArmD = 0, sDiag = 0;
let kqA = -1, kqC = -1, kqD = -1;
let basePoll = -2, post129 = -2, late129 = -2, late129e = -1;
let helperRet = -2;
const dParam = { p: 0 };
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
function makeThread(t, body) {
  const st = malloc(0x800);
  const param = malloc(0x68);
  const tl = malloc(0x40);
  const ct = malloc(8);
  const pt = malloc(8);
  const hH = st + 0x400;
  const hb = [];
  hb.push(t.pop_rax); hb.push(t.ret);
  body(hb, hH);
  for (let i = 0; i < hb.length; i++) write64(hH + i * 8, hb[i]);
  write64(param + 0x00, t.pop_rax);
  write64(param + 0x10, st);
  write64(param + 0x18, 0x400);
  write64(param + 0x20, tl);
  write64(param + 0x30, ct);
  write64(param + 0x38, pt);
  return param;
}
function park(t, hb, hH) {
  const at = hb.length;
  hb.push(t.pop_rax); hb.push(SYS.nanosleep);
  hb.push(t.pop_rdi); hb.push(parkTs);
  hb.push(t.pop_rsi); hb.push(0);
  hb.push(t.syscall_wrapper);
  hb.push(t.pop_rsp); hb.push(hH + at * 8);
}
function star(t, hb, slot, value) {
  hb.push(t.pop_rax); hb.push(value);
  hb.push(t.pop_rdi); hb.push(slot);
  hb.push(t.store_rax);
}
function poc_prepare() {
  ch = malloc(K * 0x20);
  tsArr = malloc(K * 16);
  chOri = malloc(M * 0x20);
  evbuf = malloc(M * 0x20);
  tsLong = malloc(16);
  sleep50 = malloc(16); sleep20 = malloc(16); parkTs = malloc(16); tsZero = malloc(16);
  pbig = malloc(P406_BIG * 8);
  sMark = malloc(8); sArmC = malloc(8); sClose = malloc(8); sArmD = malloc(8); sDiag = malloc(8);
  write64(sleep50, 0n); write64(sleep50 + 8, 50000000n);
  write64(sleep20, 0n); write64(sleep20 + 8, 20000000n);
  write64(parkTs, 100n); write64(parkTs + 8, 0n);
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
    return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P406_BIG, 0], tag: 'basePoll' },
            { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  if (R === 2) {
    fillBurst(); fillkev(chOri, M, 0x7000, tsLong);
    read_slots_reset();
    const lk = Number(t.errno_fn) - OFFSETS.lk_errno;
    const thrNew = lk + 0x1d470;
    dParam.p = makeThread(t, (hb, hH) => {
      star(t, hb, sMark, 0x4142);
      hb.push(t.pop_rax); hb.push(SYS.kevent);
      hb.push(t.pop_rdi); hb.push(kqC);
      hb.push(t.pop_rsi); hb.push(ch);
      hb.push(t.pop_rdx); hb.push(K);
      hb.push(t.pop_rcx); hb.push(0);
      hb.push(t.pop_r8); hb.push(0);
      hb.push(t.pop_r9); hb.push(0);
      hb.push(t.syscall_wrapper);
      hb.push(t.pop_rdi); hb.push(sArmC); hb.push(t.store_rax);
      hb.push(t.pop_rax); hb.push(SYS.close);
      hb.push(t.pop_rdi); hb.push(kqC);
      hb.push(t.syscall_wrapper);
      hb.push(t.pop_rdi); hb.push(sClose); hb.push(t.store_rax);
      hb.push(t.pop_rax); hb.push(SYS.kevent);
      hb.push(t.pop_rdi); hb.push(kqD);
      hb.push(t.pop_rsi); hb.push(chOri);
      hb.push(t.pop_rdx); hb.push(M);
      hb.push(t.pop_rcx); hb.push(0);
      hb.push(t.pop_r8); hb.push(0);
      hb.push(t.pop_r9); hb.push(0);
      hb.push(t.syscall_wrapper);
      hb.push(t.pop_rdi); hb.push(sArmD); hb.push(t.store_rax);
      hb.push(t.pop_rax); hb.push(SYS.nanosleep);
      hb.push(t.pop_rdi); hb.push(sleep20);
      hb.push(t.pop_rsi); hb.push(0);
      hb.push(t.syscall_wrapper);
      hb.push(t.pop_rax); hb.push(SYS.kevent);
      hb.push(t.pop_rdi); hb.push(kqD);
      hb.push(t.pop_rsi); hb.push(0);
      hb.push(t.pop_rdx); hb.push(0);
      hb.push(t.pop_rcx); hb.push(evbuf);
      hb.push(t.pop_r8); hb.push(M);
      hb.push(t.pop_r9); hb.push(tsZero);
      hb.push(t.syscall_wrapper);
      hb.push(t.pop_rdi); hb.push(sDiag); hb.push(t.store_rax);
      park(t, hb, hH);
    });
    return [
      { address: thrNew, args: [dParam.p, 0x68], tag: 'thrD' },
      { rax: SYS.nanosleep, address: t.syscall_wrapper, args: [sleep50, 0], tag: 'sleep' },
      { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  if (R === 3) {
    return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P406_BIG, 0], tag: 'post129' },
            { address: t.errno_fn, args: [], tag: 'errno' }];
  }
  return [{ rax: SYS.poll, address: t.syscall_wrapper, args: [pbig, P406_BIG, 0], tag: 'late129' },
          { address: t.errno_fn, args: [], tag: 'errno' }];
}
function read_slots_reset() {
  write32(sMark, 0); write32(sArmC, 0xdeadbeef); write32(sClose, 0xdeadbeef);
  write32(sArmD, 0xdeadbeef); write32(sDiag, 0xdeadbeef);
}
function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  const errnoAt = (p) => { try { return read_uint32(read_memory(Number(BigInt.asUintN(64, p)), 4, 'e'), 0); } catch (x) { return -1; } };
  const slot = (a) => { try { return read_uint32(read_memory(a, 4, 's'), 0); } catch (x) { return -1; } };
  if (R === 0) { kqA = num(v[1]); kqC = num(v[2]); kqD = num(v[3]); return false; }
  if (R === 1) { basePoll = num(v[1]); beacon('P406CAL', `basePoll129=${basePoll}|a=${A_FIXED}`); return false; }
  if (R === 2) { helperRet = num(v[1]); return false; }
  if (R === 3) {
    post129 = num(v[1]);
    const ep = v[2]; if (ep !== null && ep !== undefined) late129e = errnoAt(ep);
    const mark = slot(sMark), ac = slot(sArmC), cl = slot(sClose), ad = slot(sArmD), pd = slot(sDiag);
    beacon('P406P', `helper=${helperRet}|mark=0x${(mark>>>0).toString(16)}|armC=${ac}|close=${cl}|armD=${ad}|pollD=${pd}|post129=${post129}`);
    return false;
  }
  late129 = num(v[1]);
  const ep = v[2]; if (ep !== null && ep !== undefined) late129e = errnoAt(ep);
  beacon('P406LATE', `late129=${late129}/${late129e}`);
  return false;
}
function poc_finish() {
  beacon('P406', `a=${A_FIXED}|helper=${helperRet}|base=${basePoll}|post=${post129}|late=${late129}/${late129e}`);
}
