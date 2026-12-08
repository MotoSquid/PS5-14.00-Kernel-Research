// Does a call with a stack argument return correctly? No sendfile here.
// uid_stk: getuid with stack_args[0] -> exercises pop_rdi/arg/resume path.
// uid_plain: control.
function poc_run() {
  const lkbase = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  const S = (rva) => lkbase + rva;
  return [
    { address: S(0x1cba0), args: [], stack_args: [0], tag: 'uid_stk' },
    { address: S(0x1cba0), args: [], tag: 'uid_plain' },
  ];
}
