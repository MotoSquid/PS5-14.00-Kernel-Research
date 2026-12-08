// Phase 2 reachability probe: Sony-specific namedobj_create.
// PS5 syscall table: sys_namedobj_create = 0x22D. A positive return is a
// named-object handle; -1 is unclassified (sandbox denial or bad arguments),
// because the raw stub does not populate errno.
function poc_run() {
  const name = alloc_string('galberik_namedobj');
  return [
    {
      rax: 0x22d,
      address: native_context.targets.syscall_wrapper,
      args: [name, 0, 0],
      tag: 'namedobj_create',
    },
  ];
}
