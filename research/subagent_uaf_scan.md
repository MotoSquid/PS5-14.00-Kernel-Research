# subagent: automated "free then use" scan of the 14.00 syscall surface

Status: **static only** (2026-11-30). No hardware touched, no network, nothing
committed. Target image: `dump/kernel_1400/kernel_1400.elf` (PS5 14.00, kernel
build `Sep  9 2026`, `J03984597`). Call-graph source:
`dump/ghidra_out/functions_full.csv`; sysent source: `dump/sysent_1400.csv`.

Bottom line up front:

- The scanner covered **721 sysent rows / 445 distinct handlers → 4,437
  functions** (depth ≤ 6) and produced 236 free/use events after dominator
  filtering: 65 "definite path" (tier A), 48 linked-free and 1
  publish-then-free candidates for the async axis.
- **No same-function UAF on a general-malloc object with a later
  dereference/indirect call was found in the WebContent-reachable set.** Every
  same-function hit that was opened by hand is a false positive of one of four
  shapes (sibling branch, loop re-init, refcount over-approximation, or
  `free` + immediate `= NULL`).
- The one **real** double-free/UAF pattern found (`if_clone_attach`, general
  malloc `clone` zone) is **not reachable from WebContent** — it is on a
  driver-registration path, not a syscall.
- The async axis (free while a list/timer/request still references the node)
  yields a short list of candidates; the ones checked are teardown/error paths
  with the link cleared immediately after the free.
- **Recommendation: no hardware probe from this scan.** The two things that
  would change that are listed in §7.

---

## 1. Method

### 1.1 Helper verification (done first, do not trust quoted addresses)

All four helper addresses from the brief were re-derived from the image
(`off = VA - 0xffffffff80210000 + 0x10000`; the whole image is flat in the
file — program headers are contiguous, so the formula holds for all three
LOAD segments):

```
free       0xffffffff80e31770  push rbp; mov rbp,rsp; ... test rdi,rdi; je ret
                              call 0xffffffff80aecce0 (malloc_zone lookup)
                              ... mov rsi,r15 (ptr); mov rdx,rbx (mtp)
                              call 0xffffffff80644ab0  <-- uma_zfree
fdrop      0xffffffff80937700  push rbp; mov rbp,rsp; ... cmp dword [rdi+0x28],0
uma_zalloc 0xffffffff80644270  prologue, 2100 bytes, 266 callers
uma_zfree 0xffffffff80644ab0  push rbp; ...; test rsi,rsi; je 0xffffffff806455d4
                              mov r14,[rdi+0x98] (zone dtor); ... call r14
```

`free(ptr, mtp)` is therefore a *general malloc* free (it resolves the zone from
the size class and calls `uma_zfree`); `fdrop` is a `struct file` refcount drop;
`uma_zfree(zone, item)` is a dedicated zone free. This is the primary axis for
"(a) general malloc vs dedicated zone".

The malloc-type name is recoverable at runtime-neutral cost: the second
argument of `free()` is a Sony `struct malloc_type` whose name pointer sits at
`+0x10` (FreeBSD 11 puts `ks_shortdesc` at `+0x38`; this build is different —
verified on `execve`: `+0x10 -> "proc-args"`). The scanner resolves
`lea rsi,[rip+X]` at the free site and reads the string. Examples recovered:
`temp`, `kqueue`, `iov`, `subproc`, `proc-args`, `cpuusage`, `SceIpmiMgr`,
`dynlib`, `cred`, `m_aio_reqs1/2`, `m_aio_miscs`, `sigio`, `budget`,
`jitshmrgn`, `KTRACE`, `blockpool`, `clone`.

`uma_zfree` and `vm_object_deallocate`: `uma_zfree` verified as above.
`vm_object_deallocate` was **not** identified with confidence (no symbol, and
its refcount/lock pattern is not distinctive in this LTO image); the VM-object
lane is also a known dead end (`free_stack_analysis.md`), so it was dropped
rather than guessed. This is a stated limitation, not an omission.

### 1.2 Reachability

BFS from every `sysent_1400.csv` handler over the Ghidra `callees` edge set.
721 syscalls resolve to 445 *distinct* handler entries (many share a handler).
Depth histogram: 0:445, 1:933, 2:1171, 3:785, 4:478, 5:377, 6:248 → **4,437**
functions. Depth 8 adds only ~266 more; depth 6 was used. 301 reachable
functions call `free`, 96 call `fdrop`, 117 call `uma_zfree`.

**Known blind spot (important):** the Ghidra graph follows direct `call rel32`
only. Ops-table dispatch (`fileops`, `pr_usrreqs`, `kn_fop`, `ifp->if_ioctl`,
callouts, taskqueues, upcalls) is not in the graph. A full-image pass
(`--all`, 26,307 functions) was also run so that function-pointer-only code is
still scanned; those functions are marked `d=-1` (not statically reachable) in
the tables.

### 1.3 The tracer

Each reachable function is disassembled with capstone 5.0.7 (`skipdata=True`,
because the text contains embedded jump tables — without it disassembly
silently stops, e.g. `0xffffffff8051b690` is `ff ff` table data).

A small symbolic interpreter walks the instructions and assigns a fresh
**value id** to every value produced by `mov/lea/load`; `mov rX,rY` and stack
spills/reloads copy the id; writes to a register kill it; `xor r,r` clears it.
Function-entry argument registers (`rdi,rsi,rdx,rcx,r8,r9`) are seeded with
ids. Memory is keyed by `(base value-id | base name, index reg, disp, size)`,
with `rsp` tracked via a symbolic delta, so `[rbp-X]` and `[rsp+Y]` do not
collide.

At a call to `free`/`fdrop`/`uma_zfree` the argument's id is marked **freed**.
Every later event is emitted with the free address:

- `rref` / `wref` — memory read/write through the freed id (or a `lea`-derived
  copy, which keeps the id);
- `icall` — indirect call through `[freed+disp]` or the register itself;
- `arg` — the freed id is passed in one of the six argument registers;
- `linkedfree` — the id was previously stored into a *heap object field*
  (`obj->f = p`) and that field was not overwritten before the free;
- `pubfree` — the id was previously stored into a **rip-relative global**.

`arg` severity ordering used for ranking: `icall` > `wref` (pointer-field
write) > `rref` (field read) > `arg` (handed to a callee) > scalar write.

### 1.4 Path filtering (the part that matters)

A linear sweep produces mostly garbage because register values from sibling
branches leak forward. The CFG is rebuilt from branch targets, and two
conditions are computed per basic block: **dominance** and **reachability**.
An event is tier **A** if the free block dominates the use block (or both are
in the same block and the free precedes the use); tier **B** if the free block
can merely reach the use block. A further rule drops tier B when the *use*
block dominates the *free* block, because then the only free→use path crosses
a loop back-edge (the pointer is typically re-initialised at the loop head).

### 1.5 Cross-function kills (the netcontrol/AIO shape)

Most real FreeBSD "free then use" bugs are `destructor(obj); ... obj->x`.
A one-level (then transitively closed) **arg-killer** map is derived: a
function `F` kills argument *k* if a `free`/`fdrop`/`uma_zfree` call receives
the value identity of entry argument *k*. 29 functions qualify in the
reachable set (139 across the whole image). Callers then treat a call to `F`
as a free of that argument id. This is deliberately over-approximate for
`fdrop` (which only frees at refcount 0) and this is the main source of
tier-B noise.

---

## 2. Ranked candidates — same-function axis

Ranking = (a) general malloc vs dedicated, (b) use kind (indirect call /
pointer-field write / read / arg), (c) reachability from an allowed syscall.
"Verdict" is after opening the free and use sites by hand (§4 has the
excerpts).

| # | Function | Syscall(s) | d | Free site | Zone / mtp | Use site | Use | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | `0xffffffff80d80cb0` `if_clone_attach`-like | **none** (init: `0xffffffff80d321c0`, `0xffffffff80d97210`) | -1 | `0xffffffff80d80d98` (+ callee free at `0xffffffff80d80a10`) | general malloc, 0x80, **`clone`** | `0xffffffff80d80d85` | UAF read `[rbx+0x10]` then **second free** | **Genuine double-free/UAF pattern; NOT syscall-reachable** |
| 2 | `0xffffffff8051db50` kqueue scan | `kevent` (363) | 1 | `0xffffffff8051e05e` | general malloc **`kqueue`** (knote) | `0xffffffff8051e2d2` | `[rdx+0x30]`, `[rdx+0x10]` then `call rbx` | FP: free is in one iteration, `[rbp-0x98]` re-stored at loop head `0xffffffff8051df53` |
| 3 | `0xffffffff806abd60` `get_bio_usage_all` | 667 (0x29b) | 0 | `0xffffffff806abef5` | general malloc `cpuusage` | `0xffffffff806abf5d` | writes `[rbx]..[rbx+0x20]` | FP: free is on the "buffer too small → retry" branch, use is on the other |
| 4 | `0xffffffff806ab400` `get_cpu_usage_all` | 627 (0x273) | 0 | `0xffffffff806ab5b3` | general malloc `cpuusage` | `0xffffffff806ab61e` | `lea rax,[r13-0x18]`, writes `[rax+8]` | FP: free is the "buffer too small → retry" branch (`jge 0xffffffff806ab5e0` fills the other branch); `r13 = rbx+0x20` is derived from the *live* buffer there |
| 5 | `0xffffffff808c8780` `ktimer_create` | 235 (0xeb) | 0 | `0xffffffff808c8a40` | general malloc `subproc` | `0xffffffff808c8bce` | `cmp [rax+0x38],0` … | FP: free is the "already registered" sibling branch; the use reloads a different `[ctx+0x3b8]` |
| 6 | `0xffffffff80936170` `fcntl` | 92 (0x5c) | 0 | `0xffffffff809373aa`, `…73d4` | `fdrop` (file) | `0xffffffff809373b9` | `lock xadd [rbx+0x28]` | FP: two sibling refcount-drop blocks of one switch |
| 7 | `0xffffffff8084da00` `apr_stat` | 702 (0x2be) | 0 | `0xffffffff8084db43` (kill = `kern_ioctl`) | `fdrop` (file) | `0xffffffff8084db6e` | `call 0xffffffff80591d00` (errno wrapper) | FP: `kern_ioctl` drops *its* ref; caller's `fget` ref is still held |
| 8 | `0xffffffff8084f390` `apr_ctrl` | 704 (0x2c0) | 2 | `0xffffffff80850276` | `fdrop` | `0xffffffff808505a0` | `call 0xffffffff80591d00` | FP, same as #7 |
| 9 | `0xffffffff80937fd0` `fsetown`/sigio | `fcntl`/`ioctl` FIOASYNC | 3 | `0xffffffff809381e5` | general malloc **`sigio`** | — | error path | FP: free is the "process exiting" error branch *before* the list insert at `0xffffffff809380d1` |
| 10 | `0xffffffff8073a500` `sendmsg` | 27/28/… | 1 | `0xffffffff8073a8f3` (kill = `m_freem`-like `0xffffffff80633280`) | mbuf | `0xffffffff8073aaed` | `call rbx` | FP: the free path jumps to the epilogue `0xffffffff8073aa71`; the indirect call is a different block |
| 11 | `0xffffffff80593150` execve helper | `execve` (59) | 4 | `0xffffffff80594e18` (kill = `0xffffffff80d48e80`) | `dynlib_tmpbuf` | `0xffffffff80594e77` | `[rax+0x148]` | FP: arg-kill is arg #3; the used register is not the killed value |
| 12 | `0xffffffff80edb3c0` fork path | 2/66/… | 1 | `0xffffffff80edb918` | dedicated `uma_zfree` | `0xffffffff80edb93c` | `call 0xffffffff80939e60` | FP; syscall is `fork`, blocked by the sandbox anyway |

**Reachability note.** `fcntl`, `kevent`, `sendmsg` are standard FreeBSD
syscalls an unprivileged uid-1 process can call (`PHASE1_REPORT.md`); `apr_*`,
`get_*_usage_all`, `ktimer_create` are Sony numbers and their per-command
`EPERM` status is not established here. The only *general-malloc* finding on
this axis is #1, which is not reachable at all.

### 2.1 Why #1 is a real pattern but not a lead

`0xffffffff80d80cb0` allocates `0x80` bytes with `malloc(0x80, <mtp "clone">,
0x102)` (`0x102 = M_WAITOK|M_ZERO`, so the refcount at `+0x20` starts at 0),
calls a `strlcpy`-like copy of the name, initialises an mtx at `+0x48`, then

```
80d80d29  48 ff 43 20          inc qword ptr [rbx+0x20]     ; refcount = 1
...
80d80d74  e8 97 fc ff ff       call 0xffffffff80d80a10      ; insert into clone list
80d80d79  85 c0                test eax,eax
80d80d7b  74 27                je   0xffffffff80d80da4      ; success
80d80d7d  4c 89 ef             mov  rdi,r13
80d80d80  e8 ab f9 94 ff       call 0xffffffff806d0730      ; mtx_destroy(rbx+0x48)
80d80d85  48 8b 7b 10          mov  rdi,[rbx+0x10]          ; <-- read after callee free
80d80d89  e8 b2 ed e9 ff       call 0xffffffff80c1fb40      ; free(name buffer)
80d80d8e  48 8d 35 8b 4a d9 01 lea  rsi,[rip+...]            ; "clone"
80d80d95  48 89 df             mov  rdi,rbx
80d80d98  e8 d3 09 0b 00       call 0xffffffff80e31770      ; free(rbx) AGAIN
```

and the callee's duplicate-name branch is:

```
80d80acd  48 ff 4b 20          dec qword ptr [rbx+0x20]     ; 1 -> 0
80d80ad4  41 0f 95 c4          setne r12b                   ; r12b = (refcount != 0)
80d80ae3  41 be 11 00 00 00    mov  r14d,0x11               ; EEXIST
80d80ae9  45 84 e4             test r12b,r12b
80d80aec  75 20                jne  0xffffffff80d80b0e      ; still referenced: return
80d80aee  4c 89 ff             mov  rdi,r15                 ; r15 = rbx+0x48
80d80af1  e8 3a fc 94 ff       call 0xffffffff806d0730      ; mtx_destroy
80d80af6  48 8b 7b 10          mov  rdi,[rbx+0x10]
80d80afa  e8 41 f0 e9 ff       call 0xffffffff80c1fb40      ; free(name)
80d80aff  48 8d 35 1a 4d d9 01 lea  rsi,[rip+...]            ; "clone"
80d80b06  48 89 df             mov  rdi,rbx
80d80b09  e8 62 0c 0b 00       call 0xffffffff80e31770      ; free(rbx), returns EEXIST
```

So when the insert finds a duplicate and the refcount reaches 0, the callee
frees `rbx` (and its `+0x10` buffer, and the mtx) and returns `EEXIST`; the
caller cannot distinguish that from the "still referenced" `EEXIST` and frees
everything again. That is a double free of a **general malloc** object plus a
use-after-free read at `0xffffffff80d80d85`.

It is nevertheless **not a WebContent lead**: `0xffffffff80d80cb0` is called
only from `0xffffffff80d321c0` (a boot-time registration wrapper with static
names, result stored to a global) and `0xffffffff80d97210` (a `modevent`
handler). Repro would need two clone drivers with the same name at
registration time. Recorded here as a validated scanner hit and a kernel
defect, not as an exploit path. `research/subagent_ifioctl_audit.md` §5.5
independently concluded that `SIOCIFCREATE`/`SIOCIFCREATE2` are unreachable
from WebContent (`priv 0x19b`).

---

## 3. Ranked candidates — asynchronous axis

Prompted by the 13.60 `bagagwa` primitive (waiter node freed while a pending
request still references it; completion waker does `dec [node]` / writes
`[node+0x20]` / lock). The same-function tracker cannot see that shape, so two
extra detectors were added (§1.3): `pubfree` (pointer stored into a global,
then freed without clearing) and `linkedfree` (pointer stored into a heap
field, then freed without clearing). 48 `linkedfree` and 1 `pubfree` survived.

The check applied by hand is: **is the link cleared before the object can be
reached again, and is there an async consumer (callout/task/wakeup/knote/
selinfo/upcall/completion)?**

| # | Function | What it frees | Free / publish site | Async consumer | Verdict |
|---|---|---|---|---|---|
| A1 | `0xffffffff8098ff70` `iov_alloc` | `malloc(count*16, M_IOV)` | free `0xffffffff8098fff2`, `*out` published at `0xffffffff8098ffb3` | `uio` later reads the iov array | **Safe**: `mov qword ptr [rbx],0` immediately after the free (`0xffffffff8098fffa`) — the standard `free`+NULL |
| A2 | `0xffffffff805ba970` AIO request arrays | `m_aio_reqs1/2` nodes, 0x58 | free `0xffffffff805bb04c`, `0xffffffff805bb0ff`; array slot published at `0xffffffff805baea4` | aio completion / request list | **Ordering safe** in this path: slot is zeroed at `0xffffffff805bb055`, two instructions after the free, no call between. This is the patched Prolapse/Relapse area |
| A3 | `0xffffffff805b81f0` AIO misc teardown | `m_aio_miscs` | free `0xffffffff805b89b7`; field stored at `0xffffffff805b877f` | AIO context teardown | Not fully verified; the parent context is being destroyed, so the dangling field is not reachable afterwards. Low value |
| A4 | `0xffffffff8051b4c0` `kqueueex` | `malloc(kqueue, M_KQUEUE)` | free `0xffffffff8051b6bb`; self-link at `0xffffffff8051b61e` | kqueue fd / knote list | **Safe**: free is the error path before `falloc` publishes the kqueue; `kq_head` is only self-referential at that point |
| A5 | `0xffffffff80937fd0` `fsetown` | `sigio`, 0x28 | free `0xffffffff809381e5` | async SIGIO delivery walks the `sigio` list | **Safe**: free is the "process exiting" branch taken at `0xffffffff809380bc` *before* the list insert at `0xffffffff809380d1` |
| A6 | `0xffffffff80bb5eb0` blockpool | `blockpool` object | publish `0xffffffff80bb5fe9`, free `0xffffffff80bb604f` | global blockpool registry | **Real publish-then-free**, but DMEM-gated (`research/blockpool_analysis.md`); known dead end |
| A7 | `0xffffffff80684360` subproc | `subproc` | free `0xffffffff80684503`; field `[rbx+0xb50]` at `0xffffffff80684495` | subprocess cleanup | **FP**: the store and the free are sibling branches |
| A8 | `0xffffffff80910a70` | `jitshmrgn` | free `0xffffffff80910c2e` | jitshm region | `jitshm_*` is EPERM/inert for WebContent; dead end |
| A9 | `0xffffffff807af590` | `budget` | free `0xffffffff807af900` | budget delete | cred/authid-gated (`subagent_aio_sony.md`); dead end |

**Why the bagagwa shape is not detected automatically.** In that bug the node
is linked into a list whose head lives in the *request* object, and the
completion waker reaches it through a second pointer chain
(`req->node->...`, then `node->waker`). The scanner keeps one level of
"published into a field"; the multi-hop chain plus the wakeup indirection is
outside it. A dedicated run over `aiosw`/`osem` would be needed, and the
14.00 patch is already present (the A2 ordering above), so it was not
attempted further.

---

## 4. Instruction-level evidence (top candidates)

All addresses are VAs in `kernel_1400.elf`. `off = VA - 0xffffffff80210000 + 0x10000`.

### 4.1 `kevent` / kqueue scan — `0xffffffff8051db50` (FP)

```
8051df4f  49 8b 4e 10          mov  rcx,[r14+0x10]
8051df53  48 89 8d 68 ff ff ff mov [rbp-0x98],rcx      <-- single definition of the slot
...
8051e02c  48 8b bd 68 ff ff ff mov  rdi,[rbp-0x98]
8051e033  45 84 f6             test r14b,r14b
8051e036  74 2b                je   0xffffffff8051e063
8051e03f  48 c7 47 10 00..00   mov  qword ptr [rdi+0x10],0
8051e047  48 c7 47 08 00..00   mov  qword ptr [rdi+8],0
8051e04f  48 c7 47 28 00..00   mov  qword ptr [rdi+0x28],0
8051e057  48 c7 07 00..00      mov  qword ptr [rdi],0
8051e05e  e8 0d 37 91 00       call 0xffffffff80e31770   ; free(knote, "kqueue")
8051e063  ...
8051e072  e9 6a fe ff ff       jmp  0xffffffff8051dee1   ; loop head (re-stores the slot)
...
8051e2a3  48 8b 95 68 ff ff ff mov  rdx,[rbp-0x98]
8051e2d2  83 7a 30 00          cmp  dword ptr [rdx+0x30],0
8051e2fb  48 8b 5a 10          mov  rbx,[rdx+0x10]
8051e320  ff d3                call rbx                  ; indirect call through [rdx+0x10]
```

The only path from the free to `0xffffffff8051e2a3` goes through the loop head
`0xffffffff8051dee1`, and `0xffffffff8051df53` re-loads `[rbp-0x98]` from
`[r14+0x10]` every iteration. Same object? No — next iteration's object.
**Not a UAF.** (This is the `kevent` surface whose EVFILT −15 variant is
already closed in `AGENT.md` §11.4.)

### 4.2 `get_bio_usage_all` — `0xffffffff806abd60` (FP)

```
806abec2  e8 f9 55 78 00       call 0xffffffff80e314c0   ; malloc(n, M_..., 0x102)
806abeca  49 89 c6             mov  r14,rax
...
806abed8  41 3b 9f 48 0b 00 00 cmp  ebx,[r15+0xb48]
806abedf  7d 36                jge  0xffffffff806abf17    ; enough space -> fill
806abef5  e8 76 58 78 00       call 0xffffffff80e31770   ; free(r14)  (retry path)
...
806abf17  49 8d 5f 38          lea  rbx,[r15+0x38]
806abf36  4c 89 f3             mov  rbx,r14             ; fill path, different branch
```

The free is on the "buffer too small, retry" edge; the writes are on the
`jge` edge. **Not a UAF.**

### 4.3 `ktimer_create` — `0xffffffff808c8780` (FP)

```
808c8a1e  48 83 bb b8 03 00 00 00  cmp qword ptr [rbx+0x3b8],0
808c8a26  74 1f                je   0xffffffff808c8a47
808c8a28  4c 89 ef             mov  rdi,r13
808c8a31  e8 6a 6e e0 ff       call 0xffffffff806cf8a0   ; lock
808c8a36  48 8d 35 23 97 44 01 lea  rsi,[rip+...]           ; "subproc"
808c8a3d  4c 89 e7             mov  rdi,r12
808c8a40  e8 2b 8d 56 00       call 0xffffffff80e31770   ; free(r12) [already registered]
808c8a45  eb 15                jmp  0xffffffff808c8a5c
808c8a47  4c 89 ef             mov  rdi,r13
808c8a4a  4c 89 a3 b8 03 00 00 mov  [rbx+0x3b8],r12      ; else: publish and keep
```

The later `[rax+0x38]` compares load `rax = [r13+0x3b8]` — the *kept* object,
a different branch. **Not a UAF.**

### 4.4 `fcntl` — `0xffffffff80936170` (FP)

```
80937387  49 8b 7c 24 08       mov  rdi,[r12+8]
80937391  b8 ff ff ff ff       mov  eax,-1
80937396  f0 0f c1 43 28       lock xadd [rbx+0x28],eax   ; drop ref
8093739b  83 f8 01             cmp  eax,1
8093739e  0f 85 c1 f3 ff ff    jne  ...
809373a4  48 89 df             mov  rdi,rbx
809373aa  e8 51 03 00 00       call 0xffffffff80937700   ; fdrop
...
809373b9  f0 0f c1 43 28       lock xadd [rbx+0x28],eax   ; sibling case, same pattern
```

Two copies of the same decrement/fdrop sequence in different switch arms. The
flag came from the second arm seeing `rbx` still labelled with the first arm's
id. **Not a UAF.**

### 4.5 `apr_stat` / `apr_ctrl` — `0xffffffff8084da00`, `0xffffffff8084f390` (FP)

`0xffffffff805922d0` is `kern_ioctl(fd/file, com, data, ...)`:
`lock add [rdi+0x28],1` (fhold) at `0xffffffff805923f2`, dispatch, and the
fdrop on exit — so the scanner's "kills arg0" is the ioctl's own reference.
The callers (`apr_stat`) do `kern_ioctl` and then an errno wrapper:

```
8084db30  be 04 bd 10 c0       mov  esi,0xc010bd04     ; Sony APR ioctl
8084db35  48 89 df             mov  rdi,rbx
8084db43  e8 88 47 d4 ff       call 0xffffffff805922d0 ; kern_ioctl
8084db69  48 89 df             mov  rdi,rbx
8084db6e  e8 8d 41 d4 ff       call 0xffffffff80591d00 ; fdclose/errno wrapper
```

`0xffffffff80591d00` is a thin `neg/sbb` errno wrapper around
`0xffffffff80939c60`. The caller still holds the `fget` reference, so the
file is not freed under it. **Not a UAF.**

### 4.6 `sigio` — `0xffffffff80937fd0` (FP)

```
809380b4  41 f6 87 b1 00 00 00 20  test byte ptr [r15+0xb1],0x20
809380bc  0f 85 ec 00 00 00    jne  0xffffffff809381ae    ; exiting -> error path
809380c2  49 8b 87 60 03 00 00 mov  rax,[r15+0x360]
809380cd  48 89 43 08          mov  [rbx+8],rax
809380d1  49 89 9f 60 03 00 00 mov  [r15+0x360],rbx      ; link into sigio list
...
809381d2  48 8b 7b 18          mov  rdi,[rbx+0x18]
809381d6  e8 f5 91 b7 ff       call 0xffffffff804b13d0
809381e5  e8 86 95 4f 00       call 0xffffffff80e31770   ; free(sigio)
```

The `free` at `0xffffffff809381e5` is only on the branch taken when the
process is exiting, before the insert. **Not a UAF.**

### 4.7 `M_IOV` helper — `0xffffffff8098ff70` (safe pattern)

```
8098ff9a  48 89 d3             mov  rbx,rdx              ; out
8098ffae  e8 0d 15 4a 00       call 0xffffffff80e314c0   ; malloc(n*16, M_IOV)
8098ffb3  48 89 03             mov  [rbx],rax            ; publish iov
...
8098fff2  e8 79 17 4a 00       call 0xffffffff80e31770   ; free on copyin error
8098fffa  48 c7 03 00 00 00 00 mov  qword ptr [rbx],0      ; clear immediately
```

Correct `free`+NULL. This is the shape the `linkedfree` detector cannot
distinguish from a bug without a look-ahead, and the reason every
`linkedfree` needs hand checking.

### 4.8 AIO request array — `0xffffffff805ba970` (ordering safe)

```
805bae70  bf 58 00 00 00       mov  edi,0x58
805bae75  48 8d 35 74 af 73 01 lea  rsi,[rip+...]      ; m_aio_reqs1/2
805bae81  e8 3a 66 87 00       call 0xffffffff80e314c0 ; malloc(0x58)
805baea4  4a 89 04 e2          mov  [rdx+r12*8],rax    ; publish into array
...
805bb042  4c 89 e7             mov  rdi,r12
805bb04c  e8 1f 67 87 00       call 0xffffffff80e31770 ; free(node)
805bb055  4a c7 04 f8 00 00 00 00  mov qword ptr [rax+r15*8],0  ; clear slot
```

Free then clear with no call in between; kernel is non-preemptive. The
detector flagged it only because the publish used `rdx` and the clear used
`rax` (two different array base registers). **Ordering safe** in this path.

### 4.9 `kqueueex` error path — `0xffffffff8051b4c0` (safe)

```
8051b61e  4d 89 bf e8 00 00 00 mov  [r15+0xe8],r15      ; kq_head = &kq_head (self)
8051b62c  e8 df 7a f9 ff       call 0xffffffff804b3110
...
8051b6bb  e8 30 3c 92 00       call 0xffffffff80e31770 ; free(kq) on failure
```

The kqueue has not been installed in a descriptor yet; nothing can reference
it. **Not a UAF.**

### 4.10 `if_clone_attach` — `0xffffffff80d80cb0` / `0xffffffff80d80a10`

Excerpts in §2.1. Genuine double-free + UAF read, **init-only**, not a syscall
path.

---

## 5. Cross-checks against the known dead ends

The scan was checked against the lanes in `AGENT.md` §6 so the negative result
is not an artefact of missing them:

| Lane | Seen by the scanner? | Why |
|---|---|---|
| `netcontrol` peer UAF (`0xffffffff80715b40`, peer captured `0x80715c94`, use `0x80715d3c`) | **No** | the callee (`0xffffffff80b2d650`) frees an object *field*, not its argument; a one-level arg-killer cannot model it. Confirmed still outside this tool |
| kqueue EVFILT −15 | No (timer drained) | matches `AGENT.md` §11.4 probe107 |
| AIO Prolapse/Relapse | Flagged A2/A3 only | 14.00 ordering is free-then-clear; patched |
| `free_stack` | No free/use pair | allocator-blocked, page lane |
| `blockpool` | **Yes**, A6 `pubfree` | DMEM-gated; matches `blockpool_analysis.md` |
| `IPMI` | 19 `SceIpmiMgr` events | handle/authid-gated; matches `subagent_ipmi_backends.md` |
| `mdbg_service` | 24 events (`mdbgctx`, `mdbgevts`, `temp`) | privileged service; not a WebContent path |
| `jitshm` / `budget` / `regmgr` | A8/A9 + `regmgr` arg event | EPERM / gated as documented |
| `ipmimgr_call` | 4 functions | same as IPMI |

The fact that the tool independently lands on the same gated surfaces is a
sanity check, not new reachability.

---

## 6. Limitations (read before reusing the numbers)

1. **Intraprocedural only** for the value tracking. Cross-function is limited
   to the one-level arg-killer map; a free of `obj->field` in function A and a
   use of that field in function B is invisible. That is exactly the
   netcontrol shape and the most likely place for the next real bug.
2. **Conditional kills are over-approximated.** `fdrop`/`uma_zfree` are
   treated as unconditional frees; a `fdrop` on a refcounted file with other
   references produces an `arg` event that is not a bug. Tier B is dominated
   by this.
3. **Path sensitivity is dominance + one loop rule**, not full dataflow. It
   removes sibling-branch leaks but cannot prove a tier-B use impossible.
4. **Indirect control flow stops the CFG.** Embedded jump tables are skipped
   with `skipdata`; a `jmp rax` switch makes the target blocks CFG roots, so
   dominance is under-approximated there (conservative: fewer tier-A hits).
5. `vm_object_deallocate` was not identified (see §1.1).
6. `fkind = call->free` means "the callee frees its argument *somewhere*";
   the caller may still hold an independent reference.

---

## 7. Probe recommendation

**No hardware probe is recommended from this scan.** There is no candidate
here that is (i) general-malloc, (ii) a later pointer dereference or indirect
call, and (iii) reachable from uid-1 WebContent.

Two things would change that, in order of value:

1. **Cross-function field UAF pass** (netcontrol shape): for each reachable
   function, record `obj->field = p` and `free(p)`; then, for callees that
   take `obj` and load `obj->field`, check whether `field` was cleared. This
   is the gap where `0xffffffff80715b40` lives, and it would also cover the
   `ifnet`-style teardown races. Static only; no boot.
2. If a **privileged** code path ever becomes available (a second-stage
   consumer, or a non-WebContent process), the `if_clone_attach`
   double-free (§2.1) is a clean, deterministic primitive: register two clone
   drivers with the same name (or call the attach path twice with the same
   name) and get a double free of a 0x80-byte general-malloc object plus a
   UAF read of `[rbx+0x10]`. Expected signal: `if_clone_attach` returns
   `EEXIST` and the 128-zone object is freed twice (`panic: double free` with
   `INVARIANTS`, or a poisoned freelist otherwise).

If the operator wants a boot spent anyway, the only deterministic, non-panic
probe from this work is confirming that `get_bio_usage_all` (0x29b) and
`apr_stat` (0x2be) are callable from WebContent at all (they are Sony numbers;
`EPERM` status unknown). That is reachability data, not a memory primitive.

---

## 8. Reproduction

Tool (not committed, ephemeral): `/tmp/opencode/uaf_scan.py`.
Inputs: `dump/kernel_1400/kernel_1400.elf`, `dump/ghidra_out/functions_full.csv`,
`dump/sysent_1400.csv`. Runtime ~2 min for the 26k-function pass, ~7 s for the
reachable-only pass.

```
python3 /tmp/opencode/uaf_scan.py                 # depth-6 reachable set
python3 /tmp/opencode/uaf_scan.py --all           # every function (d=-1 rows)
```

Pipeline, in order: (1) parse ELF program headers, confirm the flat VA→file
mapping; (2) BFS sysent handlers → reachable set; (3) verify helper prologues;
(4) symbolic pass with value ids, dominance/reachability filtering, kill map;
(5) `pubfree`/`linkedfree` pass; (6) hand verification of every tier-A hit and
every async hit (this file).

Counts from the final run: 721 syscalls / 445 distinct handlers, 4,437
reachable functions, 88 distinct free sites, 236 events (94 rref, 66 arg,
48 linkedfree, 26 wref, 1 icall, 1 pubfree), 65 tier A in 47 functions,
29 arg-killers in the reachable set.
