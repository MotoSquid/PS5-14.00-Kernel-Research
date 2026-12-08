// probe129 — measure close()+socket() cost (memory-trivial; pivots safely).
//
// probe125's woken closer spent ~66 us in clock_gettime + close(U) + socket(R).
// This probe measures the same two syscalls warm on the main chain:
//   t0 -> socket(1,1,0) (U) -> t1 -> close(U) -> t2 -> socket(1,1,0) (R) -> t3
// so we can see whether socket() or close() is the expensive half.
function poc_run() {
  const t = native_context.targets;
  const backing = native_context.stage.backing;
  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };
  const MOV_EDI = native_context.module + 0x25b5a51;
  const WRAP = t.syscall_wrapper;
  const t0 = m(16), t1 = m(16), t2 = m(16), t3 = m(16);
  const val = m(4), len = m(4);
  write32(len, 4);

  const calls = [];
  const nextSlot = () => backing + RESULT_OFF + (calls.length + 1) * 8;
  const clock = (p, tag) => calls.push({ rax: 232, address: WRAP, args: [4, p, 0, 0, 0, 0], tag });

  clock(t0, 't0');
  const uSlot = nextSlot();
  calls.push({ rax: 97, address: WRAP, args: [1, 1, 0, 0, 0, 0], tag: 'sockU' });
  clock(t1, 't1');
  calls.push({ raw: [t.pop_rax, 6, t.pop_rdi, uSlot, MOV_EDI,
    t.pop_rsi, 0, t.pop_rdx, 0, t.pop_rcx, 0, t.pop_r8, 0, t.pop_r9, 0, WRAP], tag: 'closeU' });
  clock(t2, 't2');
  const rSlot = nextSlot();
  calls.push({ rax: 97, address: WRAP, args: [1, 1, 0, 0, 0, 0], tag: 'sockR' });
  clock(t3, 't3');
  calls.push({ raw: [t.pop_rax, 118, t.pop_rdi, rSlot, MOV_EDI,
    t.pop_rsi, 0xffff, t.pop_rdx, 0x1007,
    t.pop_rcx, val, t.pop_r8, len, t.pop_r9, 0, WRAP], tag: 'get' });
  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });

  globalThis.PROBE_OUTPUTS = [
    { tag: 't0', addr: t0, length: 16 },
    { tag: 't1', addr: t1, length: 16 },
    { tag: 't2', addr: t2, length: 16 },
    { tag: 't3', addr: t3, length: 16 },
    { tag: 'val', addr: val, length: 4 },
  ];
  return calls;
}
