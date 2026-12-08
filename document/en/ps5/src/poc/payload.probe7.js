// Control probe: known-failing open() + errno().
// Verifies that the one-call raw-syscall chain actually populates the
// thread-local errno. open("/nonexistent_galberik") must return -1 with
// errno=2 (ENOENT).
function poc_run() {
  const bad = alloc_string('/nonexistent_galberik');
  return [
    {
      rax: SYSCALL.open,
      address: native_context.targets.syscall_wrapper,
      args: [bad, O_RDONLY],
      tag: 'open_bad',
    },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
