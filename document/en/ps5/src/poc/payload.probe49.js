// Canary: does the one-stack-argument call path return?
// sendfile(0,0,0,0,0,0,flags=0) must fail immediately (fd 0 is not a vnode),
// then getuid must run. Both results appear only if the chain returns.
function poc_run() {
  const lkbase = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  return [
    { address: lkbase + 0x1da50, args: [0, 0, 0, 0, 0, 0], stack_args: [0], tag: 'sf_canary' },
    { address: lkbase + 0x1cba0, args: [], tag: 'getuid_ctl' },
  ];
}
