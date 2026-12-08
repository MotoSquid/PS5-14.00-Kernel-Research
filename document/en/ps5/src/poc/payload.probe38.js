// Is the Sony regmgr_call syscall (0x214) reachable from the sandbox?
// regmgr_call(0,0,0,0) -> EINVAL/EFAULT means reachable; EPERM/ENOSYS means
// gated. If reachable, the debug_menu registry keys are the next target.
function poc_run(){
  const b=Number(native_context.targets.errno_fn)-OFFSETS.lk_errno;
  return [
    {address:b+0x1c560,args:[0,0,0,0,0,0],tag:'regmgr0'},
    {address:native_context.targets.errno_fn,args:[],tag:'errno'}
  ];
}
