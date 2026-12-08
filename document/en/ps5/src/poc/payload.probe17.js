// WS3 prerequisite: thr_new reachability with real errno.
// Full stub for syscall 455 at libkernel_web RVA 0x1d470.
// thr_new(0,0) must fail with EINVAL/EFAULT; EPERM/EACCES means the sandbox
// blocks thread creation and the IPV6_MSFILTER race cannot be driven.
function poc_run() {
  const base = Number(native_context.targets.errno_fn) - OFFSETS.lk_errno;
  return [
    { address: base + 0x1d470, args: [0, 0], tag: 'thr_new_null' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
