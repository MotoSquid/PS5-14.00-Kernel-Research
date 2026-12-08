// Benign reachability: blockpool_open(0) and blockpool_open(0x500000).
// Positive fd => WebContent can create a blockpool; -1 => gated.
function poc_run() {
  const b = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  return [
    { address: b + 0x1ba70, args: [0], tag: 'bp_open0' },
    { address: b + 0x1ba70, args: [0x500000], tag: 'bp_open5m' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
