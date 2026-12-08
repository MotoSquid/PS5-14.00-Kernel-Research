// probe113 — CPU-affinity diagnostic with the accepted setsize (8..16).
//
// probe112 returned ERANGE (34) because the 14.00 cpuset_getaffinity handler
// rejects setsize outside 8..16 (check at 0x80a4c299: (setsize-0x11) < -9).
// This probe uses 16 bytes and stores each call's return.
const P113_MASKSZ = 16;

function poc_run() {
  const t = native_context.targets;
  const backing = native_context.stage.backing;
  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };
  const maskTid = m(16);
  const maskPid = m(16);

  const calls = [];
  const nextSlot = () => backing + RESULT_OFF + (calls.length + 1) * 8;
  const rawAff = (which, mask, tag) => {
    const self = nextSlot();
    calls.push({
      raw: [
        t.pop_rax, 487,
        t.pop_rdi, 3,
        t.pop_rsi, which,
        t.pop_rdx, -1,
        t.pop_rcx, P113_MASKSZ,
        t.pop_r8, mask,
        t.pop_r9, 0,
        t.syscall_wrapper,
        t.pop_rdi, self, t.store_rax,
      ],
      tag,
    });
  };

  rawAff(1, maskTid, 'tid_affinity');
  rawAff(2, maskPid, 'pid_affinity');
  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });

  globalThis.PROBE_OUTPUTS = [
    { tag: 'tid', addr: maskTid, length: 16 },
    { tag: 'pid', addr: maskPid, length: 16 },
  ];
  return calls;
}
