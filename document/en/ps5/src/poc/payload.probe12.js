// Phase 2 reachability: Sony physhm_open (PS5 syscall 0x275).
// Positive return = a physical shared-memory handle/fd; -1 is unclassified.
function poc_run() {
  const name = alloc_string('galberik_physhm');
  return [
    {
      rax: 0x275,
      address: native_context.targets.syscall_wrapper,
      args: [name, 0, 0],
      tag: 'physhm_open',
    },
  ];
}
