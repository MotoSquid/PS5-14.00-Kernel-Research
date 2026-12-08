// WS3 prerequisite, alternative to thr_new: fork() gives a second process that
// shares the AF_INET6 socket object, so two MSFILTER calls can run concurrently.
// fork() -> 0 in the child, child pid in the parent, -1 on error.
function poc_run() {
  return [
    { rax: SYSCALL.fork, address: native_context.targets.syscall_wrapper, args: [], tag: 'fork' },
    { address: native_context.targets.errno_fn, args: [], tag: 'errno' },
  ];
}
