// Sony custom syscall reachability: netgetiflist (0x7d).
// EINVAL/EFAULT => reachable and worth auditing; EPERM/ENOSYS => gated.
function poc_run(){
  const b=Number(native_context.targets.errno_fn)-OFFSETS.lk_errno;
  return [
    {address:b+0x1c5c0,args:[0,0,0,0,0,0],tag:'netgetif'},
    {address:native_context.targets.errno_fn,args:[],tag:'errno'}
  ];
}
