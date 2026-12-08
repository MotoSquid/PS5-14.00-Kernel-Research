// Phase 2 WS3: AF_INET6 datagram socket reachability.
function poc_run() {
  return [
    {
      rax: SYSCALL.socket,
      address: native_context.targets.syscall_wrapper,
      args: [28, 2, 0],
      tag: 'sock_v6_dgram',
    },
  ];
}
