// Phase 2 reachability: Sony osem_create (PS5 syscall 0x225).
// Positive return = an osem handle; -1 is unclassified (sandbox or bad args).
function poc_run() {
  const name = alloc_string('galberik_osem');
  return [
    {
      rax: 0x225,
      address: native_context.targets.syscall_wrapper,
      args: [name, 0, 0],
      tag: 'osem_create',
    },
  ];
}
