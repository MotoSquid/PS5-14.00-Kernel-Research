// WS3 no-thread lead: AF_ROUTE raw socket reachability.
// Positive fd opens the PS5 routing-socket RTM_GET stack-leak lane.
function poc_run() {
  return [
    {
      rax: SYSCALL.socket,
      address: native_context.targets.syscall_wrapper,
      args: [17, 3, 0], // AF_ROUTE, SOCK_RAW, 0
      tag: 'af_route',
    },
  ];
}
