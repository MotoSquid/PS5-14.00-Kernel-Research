// probe93 — classify the Sony EVFILT -15 (`kq hrt`) attach failure.
//
// probe91 showed: kqueue works (kq=5), stock EVFILT_TIMER (-7) attach/delete
// works (ta5=0/td5=0), but filter -15 attach fails (ha5=-1). This probe tries
// the likely parameter variants on the same kqueue (fd 5, as observed) and
// leaves the baseline add as the last syscall, so the final POC_ERRNO is the
// baseline failure reason.
//
// Every non-baseline add is followed by a delete, so no timer is left armed.
// The final baseline timer is 99 s; the kqueue is not closed, but the process
// exit cancels it. No expiry, no race.
const P93_KQ = 5;

function poc_run() {
  const t = native_context.targets;
  const lk = Number(t.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => lk + rva;
  const CALL = { kqueue: S(0x1d2d0), kevent: S(0x1b4b0) };

  const ts99 = malloc(16);
  write64(ts99, 99);
  write64(ts99 + 8, 0);
  const ts1 = malloc(16);
  write64(ts1, 1);
  write64(ts1 + 8, 0);

  const ch = (ident, filter, flags, data) => {
    const p = malloc(0x20);
    write64(p, ident);
    write16(p + 8, filter);
    write16(p + 10, flags);
    write32(p + 12, 0);
    write64(p + 16, data);
    write64(p + 24, 0);
    return p;
  };

  const EV_ADD = 0x1;
  const EV_DELETE = 0x2;
  const variants = [
    ['v_ts1', 0x4141, -15, EV_ADD, ts1],
    ['v_data0', 0x4141, -15, EV_ADD, 0],
    ['v_id0', 0, -15, EV_ADD, ts99],
    ['v_id1', 1, -15, EV_ADD, ts99],
    ['v_en', 0x4141, -15, EV_ADD | 0x4, ts99],
    ['v_oneshot', 0x4141, -15, EV_ADD | 0x10, ts99],
    ['v_receipt', 0x4141, -15, EV_ADD | 0x40, ts99],
    ['v_f14', 0x4141, -14, EV_ADD, ts99],
    ['v_f16', 0x4141, -16, EV_ADD, ts99],
  ];

  const calls = [{ address: CALL.kqueue, args: [], tag: 'kq' }];
  for (const [tag, ident, filter, flags, data] of variants) {
    const add = ch(ident, filter, flags, data);
    const del = ch(ident, filter, EV_DELETE, 0);
    calls.push({ address: CALL.kevent, args: [P93_KQ, add, 1, 0, 0, 0], tag });
    calls.push({ address: CALL.kevent, args: [P93_KQ, del, 1, 0, 0, 0], tag: tag + '_del' });
  }
  // Baseline last: same shape as probe91's ha5; final errno classifies it.
  const base = ch(0x4141, -15, EV_ADD, ts99);
  calls.push({ address: CALL.kevent, args: [P93_KQ, base, 1, 0, 0, 0], tag: 'base' });
  calls.push({ address: t.errno_fn, args: [], tag: 'errno' });

  globalThis.PROBE_OUTPUTS = [];
  return calls;
}
