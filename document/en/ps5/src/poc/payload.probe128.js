// probe128 — minimal sanity payload.
//
// Nothing but a 1 ms sleep and errno.  Used to prove the WebKit stage can
// still pivot on a fresh power cycle and that the "not enough free system
// memory" failures are environmental (or caused by the heavy probes'), not a
// broken exploit.
function poc_run() {
  const t = native_context.targets;
  const m = (n) => {
    const p = malloc(n);
    for (let i = 0; i < n; i++) write8(p + i, 0);
    return p;
  };
  const ts = m(16);
  write64(ts, 0);
  write64(ts + 8, 1000000);
  return [
    { rax: 240, address: t.syscall_wrapper, args: [ts, 0, 0, 0, 0, 0], tag: 'sleep' },
    { address: t.errno_fn, args: [], tag: 'errno' },
  ];
}
