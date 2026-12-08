# Cross-function stale-field / free-without-clear audit — PS5 14.00

**Status:** static only, 2026-11-30. No hardware, no network, no commits, no
publication. Only this file was written.
**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, build root
`J03984597`). Text base `0xffffffff80210000`, file offset = VA − base + `0x10000`;
non-text segments: R/O `0xffffffff80ef0000` @ `0xcf0000`, RW
`0xffffffff81c95000` @ `0x1a95000`.
**Fix oracle:** `dump/kernel.elf` (Oct 27 2026, `J04018345`), used only to ask
"did Sony later add a free/reference here?".
**Inputs:** `dump/ghidra_out/functions_full.csv`, `dump/sysent_1400.csv`,
`dump/tmp_diff/stage2.pkl`, `dump/tmp_diff/fuzzy_pairs2.json`.
**Prior work this builds on:** `subagent_uaf_scan.md` (recommended this pass),
`subagent_netcontrol_siblings.md`, `subagent_netevent_audit.md`,
`subagent_kqueue_scm.md`, `audit_socket_options.md`, `subagent_aio_sony.md`,
`subagent_uaf_vm_aio.md`, `subagent_uaf_sony_tables.md`.

---

## 0. Bottom line

1. **The target shape exists and is reachable, but it is the already-known
   `struct socket.so_peer` (+0x448) family.** This pass adds one more
   instruction-complete site (`sorwakeup`/`sowakeup` `0xffffffff80b2d7c0`) and
   pins **which** field is the function pointer: the peer's `so_upcall`
   (`socket+0x190`) is loaded from the freed object and called through the
   CFI-checked `call r15` at `0xffffffff80b2d6e1`. `so_upcallarg`
   (`socket+0x198`) is the argument.
2. **No new general-malloc cross-function stale field was found** in
   `struct file`/`filedesc`, `kqueue`/`knote`, `sockbuf`/`inpcb`, `pipe`,
   `mount`/`vnode`, or `proc`/`ucred`. Every candidate the scanners produced in
   those families either clears the field before the object can be reached
   again, or is protected by a reference that the free path cannot drop.
3. **One stale field is used as a function pointer** (peer `so_upcall`), and
   one as a **pointer argument** (`so_upcallarg`). **No stale field was found
   used as a size/length.** No stale field was found used as a list link
   outside the AIO queue-entry array (rank 5), which is a table of pointers
   rather than an intrusive list.
4. **Practical caveat on the function-pointer use:** the peer is reclaimed by
   the dedicated socket UMA zone, which zeroes on alloc
   (`uma_zalloc(..., M_ZERO)`), so a fresh reclaiming socket has `so_upcall ==
   NULL` and the indirect call is skipped. The only writer of `so_upcall` that
   we could attribute in this image is the accept-filter path
   (`so_head->so_accf`, +0x340), and `SO_ACCEPTFILTER` is stubbed in this
   build (`audit_socket_options.md` §3.7). So the reachable effect is the
   scalar write (`so_error = 0xa5`), the `mtx_lock` on freed memory, and the
   `sb_flags` read — not arbitrary code execution. It is still the strongest
   *structural* stale-field use found.
5. **Systematic scans are exhausted for the structures in scope** (§1): 4,437
   syscall-reachable functions, 438,901 register-relative field accesses,
   194,742 direct call sites, 45 lock-drop-then-use events, 49
   publish-then-free events, and an 18-pair lifetime-helper delta against the
   Oct 27 build. All survivors are triaged below.

---

## 1. Method

### 1.1 Whole-image field index

Capstone 5.0.7 linear disassembly of every function in `functions_full.csv`
(25,974 functions, `size ≥ 4`), recording for each instruction:

* register-relative memory accesses: base register, displacement, load/store,
  destination register (`/tmp/opencode/idx.pkl`);
* direct `call`/`jmp rel32` targets (194,742);
* RIP-relative `lea` targets.

Result: **438,901** field accesses. This lets any `(offset, R/W)` be listed
across the whole image in milliseconds, independent of the Ghidra graph.

Example counts used below:

| field | loads | stores | functions touching it |
|---|---:|---:|---:|
| `+0x448` (`so_peer`) | 113 | 44 | 98 |
| `+0x190` (`so_upcall`, also generic) | 147 | 177 | 177 |
| `+0x198` (`so_upcallarg`, also generic) | 631 | 160 | 493 |
| `+0x108` (`inp_options`, also generic) | 497 | 352 | 402 |
| `+0x78` (generic) | 1,364 | 1,097 | 1,297 |
| `+0xd8` (`pipe_sigio`, also generic) | 514 | 380 | 523 |
| `+0x170` (`v_pollinfo`, also generic) | 594 | 193 | 429 |

### 1.2 Reachability

BFS from all 721 sysent handlers over the Ghidra `callees` edge set, depth ≤ 6:
**4,437 functions** (445 distinct handlers). Depth 8 adds ~266 functions; depth
6 was used to match `subagent_uaf_scan.md` so the two result sets are
comparable.

**Blind spot (stated up front):** the Ghidra graph follows direct `call rel32`
only. `protosw`/`pr_usrreqs`, `fileops`, `kn_fop`, `vop_vector`, `cdevsw`,
callouts and taskqueues are **not** traversed. Functions reached only through
an ops table (`ip_output`, `soshutdown`, `sorwakeup`, `pipe_read`, `VOP_*`,
TCP timers) are therefore **not** in the 4,437 set even though they are
syscall-reachable. Every claim below says whether it came from the BFS or from
manual call-chain inspection.

### 1.3 The three detectors

**A. Lock-drop-then-use.** For each reachable function: capture
`reg ← [base+disp]` for `reg ∈ {rbx,r12,r13,r14,r15}`; on a call to a
release/block helper (`mtx_unlock 0x806cf8a0`, `sx_sunlock 0x80e75fb0`,
`sx_xunlock 0x80e76160`, `fdrop 0x80937700`, `free 0x80e31770`,
`uma_zfree 0x80644ab0`, `crfree 0x804b13d0`, `wakeup 0x80e2f2a0`,
`msleep 0x80e2ebe0`), look ahead in the same basic block (stop at `jmp`/`ret`
or register redefinition) for a write `[reg+disp2]`, indirect `call [reg+d]`,
`call reg`, or `lea reg+d; call`. 45 deduplicated events across 29 distinct
functions; every one is triaged in §4/§5 (most are self-list traversal
`mov rbx,[rbx]`, VM/exec paths owned by `subagent_uaf_vm_aio.md`, or the
socket-peer sites below).

**B. Publish-then-free / free-then-use (intra-function).** For each reachable
function: record `[base+disp] = p` and a later `free/uma_zfree/fdrop/crfree`
of `p` with no intervening store of zero to the field. 49 events (the
`linkedfree`/`pubfree` set from `subagent_uaf_scan.md`, re-derived here with a
CFG-correct look-ahead).

**C. Oct-27 fix oracle.** For the 403 changed function pairs, disassemble both
images, canonicalise Oct call targets through the exact-hash map in
`dump/tmp_diff/stage2.pkl` (plus explicit mappings for the 15 shifted lifetime
helpers), and diff call multisets. 18 pairs differ in a lifetime helper. A
diff that **removes** a free/drop, or that **adds a field identity check**, is
evidence of a 14.00 defect; a diff that **adds a free** is a leak fix.

Assistants: `research/kd.py` (disassembly), `/tmp/opencode/xr.py` (RIP xrefs),
`/tmp/opencode/fld.py` (per-offset access list), `/tmp/opencode/lockdrop2.py`,
`/tmp/opencode/index.py`, `/tmp/opencode/diffcallee.py`. Scratch only.

---

## 2. Struct layout facts re-derived in this pass

Needed because the PS5 layouts are not stock 11.4.

```
struct socket  (zone object size ~0x568; sodealloc tail)
 +0x00 so_count (int)        +0x08 so_options   +0x10 so_state (SS_NOFDREF 0x1,
                                                  SS_PROTOREF 0x4000)
 +0x28 so_proto   +0x30 so_head   +0x58/+0x60 so_comp/so_incomp TAILQ
 +0x74 so_timeo   +0x76 so_error  +0x78 so_sigio (struct sigio *)
 +0x88 so_rcv (0x148)  +0x1d0 so_snd (0x148)
 +0x178 = so_rcv.sb_flags (SB_KNOTE 0x100, SB_AIO 0x80, tested with 0x1bc)
 +0x190 so_upcall (fn ptr)  +0x198 so_upcallarg
 +0x2c0 = so_snd.sb_flags
 +0x318 so_cred  +0x330 so_gencnt  +0x340 so_accf
 +0x444 so_peerfd (Sony)  +0x448 so_peer (Sony)  +0x450 embedded callout

struct file
 +0x00 f_data   +0x08 f_ops    +0x10 f_cred    +0x18 f_vnode/aux
 +0x20 f_type (u16)  +0x24 f_flag (u16/u32)  +0x28 f_count
 +0x38 malloc'd aux (freed in fdrop)  +0x58 malloc'd aux (freed+cleared)

struct filedesc
 +0x00 fd_ofiles (array of 0x30-byte filedescent)
 +0x20 fd_map (bitmap)  +0x28 fd_lastfile  +0x2c fd_freefile  +0x40 fd_sx
 filedescent: +0x08 fde_file   +0x20 fde_caps (M_FILECAPS pointer or tagged)

struct vnode (from vputx/vrele 0x80752b30 / 0x80751fa0)
 +0x08 v_vnlock   +0x18 v_mount   +0x30 v_object
 +0x0b0 lock mtx   +0x170 v_pollinfo   +0x1bc v_holdcnt   +0x1c0 v_usecount
 +0x1c4 v_iflag (0x1000 = VI_DOOMED?)  +0x1c5 v_vflag   +0x1d4 v_type
 vnode free funnel: 0x80751fa0 tail 0x80752183 (uma_zfree); v_pollinfo freed
 at 0x80752111, cleared at 0x80752116.

struct sockbuf (offset from sb)
 +0x10 selinfo/knlist mutex (embedding socket: so+0x98 / so+0x1e0)
 +0x68 sb_mtx (so+0xf0 / so+0x238)  +0xc8 sb_mbcnt/cc  +0xcc sb_hiwat
 +0xd0 sb_cc  +0xf0 sb_flags (so+0x178 / so+0x2c0)

struct pipe
 +0xd8 pipe_sigio   aio fileops at 0xffffffff8277f7d0, fo_close 0x80a10ea0
```

---

## 3. Ranked candidates

Legend: **C** = confirmed by disassembly; **H** = hypothesis/conditional.
"Free site" is where the pointed-to object is freed; "stale-load" is the
instruction that loads the field; "later use" is what happens after the free
can occur. Reclaim: what allocator/zone reuses the freed object.

| # | Structure / field | Free site (object) | Stale-load site | Later use | Reclaim / zone | Reachability | Conf. |
|---|---|---|---|---|---|---|---|
| 1 | `socket.so_peer` +0x448 (read path) | `sodealloc` 0x807107c0: peer cleared 0x807108ea/fc, socket freed 0x8071017c (`uma_zfree`) | 0x80715c94 `r14=[rbx+0x448]`; 2nd block 0x80715e82 | 0x80715d3c `word [r14+0x76]=0xa5`; 0x80715d4c lock `r14+0xf0`; 0x80715d6e `call 0x80b2d650(r14,r14+0x88)` → `call [r14+0x108]` = **`peer->so_upcall`** | socket UMA zone, M_ZERO, ~0x568 | `shutdown(134)`→0x80715b40, `netabort(101)`→…; netcontrol `cmd 0x20000024` creates the link | **C shape**, race-gated |
| 2 | `socket.so_peer` +0x448 (wakeup path) | same | 0x80b2d7d1 `rbx=[rdi+0x448]` — **no lock held at all** | 0x80b2d82a lock `rbx+0xf0`; 0x80b2d82f `word [rbx+0x76]=0xa5`; 0x80b2d851 tail-jmp 0x80b2d650 → **`so_upcall`** | socket UMA zone | socket wakeup (`sorwakeup`/`soisdisconnected` 0x807160c0 → 0x80b2d7c0); ops-table path, not in BFS | **C shape**, widest window |
| 3 | `socket.so_peer` +0x448 (cmd-0x24 callout) | same | 0x80738aa1 `rax=[rdi+0x448]`, 0x80738ab1 `r14=[rbx+0x448]` (no lock) | 0x80738b16 `word [r14+0x76]=0xa5`; 0x80738b26 lock `r14+0xf0`; 0x80738b44 `call 0x80b2d650` → **`so_upcall`**; 2nd block 0x80738bb9/0x80738bc9 | socket UMA zone | callout armed by `netcontrol cmd 0x20000024`; delay is user µs | **C shape**, timing-controlled |
| 4 | netcontrol slot `[slot+8]` = bare `struct socket *` | `cmd 7`/`close` path drops the only `fget` ref; socket freed by `sodealloc` | 0x80cf3b40 `rbx=[rcx+r15+8]` | 0x80cf3bac unlock; 0x80cf3bce `word [rbx+0x76]=4`; 0x80cf3be1 `r13=[rbx+0x448]` then peer use | socket UMA zone | `netcontrol(99)` cmd 0x20000010 + timed close | **C**, fix-proven (Oct adds `fhold` 0x80cf60dc) |
| 5 | AIO object `queue_ent[]` (table of `malloc(0x58)` pointers) | `aio_multi_delete` 0x805b81f0 frees qe/reqhdr/obj after an *unverified* exclusive re-lookup (0x805b8760) | engine pending list still holds `qe` (no load; the freed object *is* the list node) | aiod worker reads `qe+0x10` (descriptor) and `qe+0x40` (`struct file *`) | malloc 0x58 → 128 zone | `aio_submit_cmd(669)` + two `aio_multi_delete(662)`; 3-bit gen ABA / sx barging | **H**, race-gated; Oct adds token check 0x805b8bfc/0x805b8c26 |
| 6 | `socket.so_upcall` +0x190 itself | n/a (field of #1/#2/#3) | 0x80b2d6ac `r15=[r14+0x108]` (= socket+0x190) | 0x80b2d6e1 `call r15` (CFI range check `cmp rax,0xa4` at 0x80b2d6c6) | needs a reclaimer with non-NULL upcall (accept filter, dead) | see #1–#3 | **H** (structurally yes, practically NULL) |
| 7 | `vnode.v_object` +0x30 | `vputx` 0x80752bb0/0x80752bb4 decrements object ref; vnode freed 0x80752183 | 0x80752bb0 | n/a after free (vnode dies) | vm_object | `fstat`/`close`/`nmount` | negative/low |
| 8 | `vnode.v_pollinfo` +0x170 | 0x80752111 `uma_zfree` | 0x80752116 **immediately stores 0** | — | dedicated pollinfo zone | vrele | **safe** |
| 9 | `pipe.pipe_sigio` +0xd8 | `pipeclose` 0x80a11160 | 0x80a10f19 `funsetown(&pipe+0xd8)` before free | `funsetown` clears `*sigiop` and `*sio_myref` | sigio malloc | `close()`/`pipe2()` | **safe** |
| 10 | `socket.so_sigio` +0x78 | `sodealloc` 0x807107c0 | 0x80710d16 `funsetown(&so+0x78)` in `soclose` before the `SS_PROTOREF` leak/free | clears both ends | sigio malloc | `close()` | **safe** |
| 11 | `inpcb.inp_options` +0x108 | `ip_pcbopts` 0x80a6b650 frees old at 0x80a6b6bc/0x80a6b6c6 | 0x80a6b6cb **`[inp+0x108]=0` before parsing new** | new stored 0x80a6b8b2 under inp lock | M_IPOPT / mbuf | `setsockopt(IP_OPTIONS)` | **safe** |
| 12 | `filedesc.fd_ofiles[] fde_file/fde_caps` | `kern_close` 0x80938260 frees fde_caps 0x80938377 | fde_file cleared 0x8093838b `[r12]=0`; caps memset 0x80938386 | — | M_FILECAPS / file UMA | `close()` | **safe** |
| 13 | `mount *` (from `file->f_vnode->v_mount`) | unmount / app-mount teardown | `fstatfs` 0x80b04b3d `r15=[r13+0x18]` | `vfs_ref` 0x80b04b49 **before** `fdrop` 0x80b04b94; `vfs_rel` 0x807e6c80 | mount zone | `fstatfs(397)` | **safe** |
| 14 | `knote.kn_fp` +0x60 | `fdrop` 0x8051ae33 | 0x8051ad66 store | 0x8051ae3b **`[r12+0x60]=0` right after** | file UMA | `kevent(363)` error path | **safe** |
| 15 | `proc.p_ucred` | `crfree` 0x804b13d0 (cred is `malloc(0x168)`) | `p_ucred` readers | readers use `td_ucred` or hold the proc lock; a *different-uid* setuid needs privilege | 512-byte malloc zone | `setuid(23)` only same-uid | low / gated |

The rest of this file is the instruction-level evidence for the positives
(§4) and the cleared list (§5), then the Oct oracle (§6).

---

## 4. Instruction-level evidence (positives)

### 4.1 `so_peer` +0x448 in `0xffffffff80715b40` (rank 1)

This is the "socket wakeup/disconnect state machine"
(`subagent_netcontrol_siblings.md` §2a). It is byte-identical in the Oct build
at `0x80716110`, i.e. **Sony did not fix it**.

Read, after dropping the global lock and before taking the socket lock:

```
80715c79  lea  rdi,[rip+0x309ae98]      ; bnet global mutex
80715c86  call 0x806cf8a0               ; mtx_unlock(global)
80715c8b  lea  rdi,[rbx+0x74]           ; &so_timeo
80715c8f  call 0x80e2f2a0               ; wakeup(&so_timeo)
80715c94  mov  r14,[rbx+0x448]          ; <-- peer captured, NO reference
80715c9b  mov  rdi,r15                  ; r15 = &so_rcv.sb_mtx
80715ca4  call 0x806cf300               ; mtx_lock(so+0xf0)
80715cb0  test word [rbx+0x178],0x1bc   ; live socket's sb_flags
80715cc1  call 0x80b2d650               ; long call while r14 is stale
...
80715d3c  mov  word [r14+0x76],0xa5     ; <-- write to freed/reused peer
80715d4c  call 0x806cf300               ; mtx_lock(peer+0xf0)
80715d51  movzx eax,word [r14+0x178]    ; read peer sb_flags
80715d6e  call 0x80b2d650               ; (r14, r14+0x88)
```

A second block repeats the pattern on the send buffer:

```
80715e82  mov  r14,[rbx+0x448]          ; peer captured again
80715ea5  test word [rbx+0x2c0],0x1bc
80715ee2  mov  word [r14+0x76],0xa5
80715ef2  mtx_lock(peer+0x238)          ; so_snd.sb_mtx
```

Free side (`sodealloc` 0x807107c0), under the bnet global mutex:

```
807108d6  call 0x80dc3810               ; callout_drain(peer+0x450) (peerfd != -1 path)
807108ea  mov  qword [rax+0x448],0      ; peer->so_peer = 0
807108fc  mov  qword [r14+0x448],0      ; so->so_peer = 0
80710920  call 0x80dc3810               ; callout_drain(so+0x450)
...
807109f0  jmp  0x80710020               ; sodealloc tail
80710170  mov  rdi,[rip+0x30a0981]      ; socket UMA zone
8071017c  call 0x80644ab0               ; uma_zfree(zone, socket)
```

So a quiescent peer link cannot dangle; the defect is that a *reader* captured
`r14` before the clear and uses it after the free. Reachability is
`shutdown(134)` → `0x8073b420` → `0x807138a0` → `0x807139b0` →
`0x80b2d870`/`0x80b2d7c0` → `0x80b2d650` → `0x80715b40`, and
`netabort(101)` → `0x8089b6c0` → `0x80b2d650` → `0x80715b40` (call chain from
`subagent_netcontrol_siblings.md` §2a, re-walked here). The link is created by
`netcontrol(99)` command `0x20000024`, which stores both links and drops both
`fget` references (`0xffffffff80738860`, same note).

**What is actually used after the free:** `+0x76` (2-byte scalar write),
`+0xf0`/`+0x238` (mutex lock), `+0x178`/`+0x2c0` (read), and `so_upcall`.

### 4.2 `so_upcall` is the function pointer — `0xffffffff80b2d650`

`0x80715d6e` calls `0x80b2d650(rdi=peer, rsi=peer+0x88)`. In the callee
`r14 = rsi`:

```
80b2d650  mov  rbx,rdi                  ; socket
80b2d65d  mov  r14,rsi                  ; &sb (or socket+0x88)
80b2d668  call 0x806f7c70               ; knlist/selfd drain on &sb_sel
80b2d66d  cmp  qword [r14],0
80b2d671  movzx eax,word [r14+0xf0]     ; sb_flags
80b2d6ac  mov  r15,[r14+0x108]          ; = socket+0x190 = so_upcall  <-- stale
80b2d6b3  test r15,r15
80b2d6b6  je   0x80b2d718               ; NULL -> skip
80b2d6b8  lea  rax,[rip-0x6c493f]
80b2d6bf  sub  rax,r15                  ; CFI range check ...
80b2d6c6  cmp  rax,0xa4                 ; ... only 0xa5/8 functions allowed
80b2d6d2  mov  rsi,[r14+0x110]          ; = socket+0x198 = so_upcallarg
80b2d6dc  mov  edx,1
80b2d6e1  call r15                      ; <-- indirect call through stale field
```

This is the only place in the audit where a field read from a freed object is
used as a **function pointer**, and `so_upcallarg` is likewise read from the
freed object as the second argument. The CFI range check (and the `M_ZERO` on
socket allocation) is what stops it from being an arbitrary-call primitive.

`so_upcall` is normally installed by the accept-filter path in the same
function (`0x80715bbb..0x80715c17`, from `so_head->so_accf` at `+0x340`), and
`SO_ACCEPTFILTER` is stubbed on this image (`do_setopt_accept_filter
0x80d2bee0` returns `ENOENT`; `audit_socket_options.md` §3.7). Hence the call
is NULL in practice for a socket-zone reclaim.

### 4.3 `so_peer` in `0xffffffff80b2d7c0` (rank 2) — no lock at capture

```
80b2d7c0  or   byte [rdi+0x118],0x20    ; SB_KNOTE-ish flag
80b2d7d1  mov  rbx,[rdi+0x448]          ; <-- peer captured with NO lock
80b2d7d8  movzx eax,word [rdi+0x178]
80b2d7df  test eax,0x1bc
80b2d7e4  je   0x80b2d7fc
80b2d7f0  call 0x80b2d650               ; live socket upcall
80b2d7fc  lea  rdi,[r14+0xf0]
80b2d809  call 0x806cf8a0               ; unlock (caller-held sb_mtx)
80b2d813  test byte [r14+0x10],1         ; SS_NOFDREF on the *live* socket
80b2d81a  lea  r14,[rbx+0xf0]           ; peer sb_mtx
80b2d82a  call 0x806cf300               ; mtx_lock(peer+0xf0)
80b2d82f  mov  word [rbx+0x76],0xa5     ; <-- peer writes
80b2d835  movzx eax,word [rbx+0x178]
80b2d841  test eax,0x1bc
80b2d851  jmp  0x80b2d650               ; peer upcall / drain
```

Compared with §4.1 this site needs no lock hand-off at all: the field is
loaded before any lock, so the only serialisation against `sodealloc` is the
`SS_NOFDREF` test on the *other* socket. Callers are `0x80716060` and
`0x807160c0` (`sorwakeup`/`soisdisconnected`), reached from socket teardown
and from `0x80b2d650`; both are ops-table paths, so this site is **not** in the
4,437-function BFS set — it is reachability-by-inspection.

### 4.4 `so_peer` in `0xffffffff80738a90` (rank 3) — user-timed callout

```
80738aa1  mov  rax,[rdi+0x448]
80738aad  or   byte [rax+0x12],4        ; also a write through the peer, no ref
80738ab1  mov  r14,[rbx+0x448]
80738b09  test byte [rbx+0x10],1
80738b16  mov  word [r14+0x76],0xa5
80738b26  call 0x806cf300               ; mtx_lock(peer+0xf0)
80738b44  call 0x80b2d650               ; peer upcall / drain
80738b59  mov  r14,[rbx+0x448]          ; second block (so_snd)
80738bb9  mov  word [r14+0x76],0xa5
80738bc9  mtx_lock(peer+0x238)
```

`0x80738aa1..0x80738ab8` is worse than §4.1/§4.2: it writes through `rax` (the
peer) *before* any lock. Confirmed detail from
`subagent_netcontrol_kernel_timer.md`: the `cmd 0x20000024` delay is in
**microseconds**, converted with the divide-by-10^6 magic and armed with
`C_HARDCLOCK`; the callout runs on CPU 0's clock ithread, outside the
WebContent cpuset. So timing is controllable, but the callback body performs
the write immediately.

### 4.5 netcontrol notify slot (rank 4) — the fix-proven one

```
80cf3b40  mov  rbx,[rcx+r15+8]          ; slot payload = bare struct socket *
80cf3b9b  mov  [rdi+r15],rdx            ; slot word update
80cf3bac  call 0x806cf8a0               ; mtx_unlock(global)
80cf3bc5  test rbx,rbx
80cf3bce  mov  word [rbx+0x76],4        ; <-- socket used with no reference
80cf3be1  mov  r13,[rbx+0x448]          ; then the peer
```

Oct 27 rewrites the slot payload to a `struct file *` and adds a reference
around the unlocked consumer: `0x80cf60d2 mov rbx,[slot+8]`,
`0x80cf60dc lock add dword [rbx+0x28],1` (fhold), `0x80cf625d lock xadd
dword [rbx+0x28],-1` / `0x80cf627c call fdrop`. That is direct evidence the
14.00 shape is a real defect, and it is why this candidate has the highest
confidence even though its read→use window is only a few instructions.

### 4.6 AIO delete identity gap (rank 5) — reference

Full analysis: `subagent_uaf_vm_aio.md` §2 and `subagent_aio_sony.md` §4.1.
Relevant to this table because the freed objects are `malloc(0x58)` queue
entries still linked in the engine's pending list, and the aiod worker later
dereferences `qe+0x10` (descriptor) and `qe+0x40` (`struct file *`, ref held).
It is **not** a not-cleared-field bug in the strict sense (the id-table entry is
freed and `id_free` clears `entry->data`), it is an object-identity/ABA gap;
included as the only surviving *reclaimable general-malloc* candidate.
14.00 phase 1 validates, releases the shared `sx`, re-acquires exclusive and
never compares the object token (`0x805b81f0`); Oct adds
`0x805b8bfc`/`0x805b8c26`.

---

## 5. Checked and cleared (with the exact clearing instruction)

These are real "field holds a pointer, the pointer's target is freed" shapes
that the scanners flagged, and that are **not** exploitable because the field
is cleared (or the holder's lifetime rules out the free) before any other
context can load it.

1. **`vnode.v_pollinfo` +0x170** — `0x80752111 call uma_zfree` then
   `0x80752116 mov qword [rbx+0x170],0`. Also `0x80752121` memsets the buf
   lists and `0x80752183` frees the vnode. Clear-immediately-after-free with
   no call between; kernel is non-preemptive.
2. **`pipe.pipe_sigio` +0xd8** — `pipe_close 0x80a10ea0` does
   `0x80a10f19 call funsetown(&pipe+0xd8)` and
   `0x80a10f32 funsetown(&peer+0xd8)` *before* `pipeclose 0x80a10f21` /
   `0x80a10f3a`. `funsetown 0x80937d00` clears `*sigiop` at `0x80937d24` and
   `*sio_myref` at `0x80937d2f`, then unlinks from the proc list.
3. **`socket.so_sigio` +0x78** — `soclose 0x80710cc0` calls
   `funsetown(&so+0x78)` at `0x80710d16` before the `so_state` tests at
   `0x80710d1b` (`test al,2` / `test al,8`) and before any leak/free, so the
   later asynchronous TCP free cannot leave a dangling `sio_myref`.
4. **`inpcb.inp_options` +0x108** — `ip_pcbopts 0x80a6b650` reads the old mbuf
   at `0x80a6b65e`, frees it (`0x80a6b6bc uma_zfree` or `0x80a6b6c6 m_freem`),
   **clears `[inp+0x108]=0` at `0x80a6b6cb`**, parses the new options, and only
   then stores the new mbuf at `0x80a6b8b2`. The caller holds the inp write
   lock (this is the same restructuring that closed CVE-2020-7457).
5. **`filedesc.fd_ofiles` fde_file/fde_caps** — `kern_close 0x80938260`
   resolves `fd_ofiles` under `fd_sx` (`0x809382fd sx_xlock(fdp+0x40)`),
   frees the `M_FILECAPS` bitmap at `0x80938377`, memsets the 0x20-byte caps
   area at `0x80938386`, and clears `fde_file` at `0x8093838b`. The array
   itself is only freed by `fdescfree 0x80939af0` after the fd table is
   unreachable.
6. **`mount *` in `fstatfs`** — `0x80b04b3d mov r15,[r13+0x18]` (v_mount),
   `0x80b04b49 call 0x807e6c40` = `vfs_ref` (lock `mount+0x18`, `inc
   [mount+0x58]`) **before** `0x80b04b94 fdrop(file)`. `vfs_rel
   0x807e6c80` releases it after the statfs copy. No stale mount.
7. **`knote.kn_fp` +0x60** — `kqueue_register 0x8051a8b0` stores the fget'ed
   file at `0x8051ad66`; the error path drops it at `0x8051ae33` and clears
   the field at `0x8051ae3b` (`mov qword [r12+0x60],0`). (The field is also
   never used without the kqueue lock; `kqueue_close` drains via `seldrain`.)
8. **`sockbuf.sb_mb` / `sb_sel.si_note`** — the only mbuf-chain free is
   `sbrelease 0x80b2def0` (called from `sodealloc` at `0x807109ab`/
   `0x807109b6`), which itself only runs after `so_count == 0`,
   `SS_NOFDREF`, and no `SS_PROTOREF` (`0x807107ca..0x807107d8`). A `recvmsg`
   in progress holds a file reference, so `sodealloc` cannot run under it;
   the two `seldrain` calls (`0x807109be`, `0x807109c6`) run before the zone
   free. No cross-thread free window.
9. **`socket.so_proto` +0x28 / `pr_usrreqs`** — `sodealloc`'s detach
   (`0x8071095e call r14`, `0x80710995 call r15`) is CFI-range-checked and
   only called while the socket is unreachable; `protosw` is static rodata.
10. **`vnode.v_object` +0x30** — `vputx 0x80752b30` loads it at
    `0x80752bb0` and decrements the object refcount (`0x80752bb4 dec qword
    [rax+0xc8]`) before the vnode is freed at `0x80752183`; the vnode is not
    re-entered afterwards (`v_usecount`/`v_holdcnt` are already 0 at
    `0x80752bc0`/`0x80752b78`).

Not reached / out of scope, per the brief and prior notes: `vm_map_entry` /
`vm_object` (`subagent_uaf_vm_aio.md` §3), `evf`/`osem` waiter lists
(`subagent_uaf_sony_tables.md` items 3–4), `budget` (cred/authid-gated),
`namedobj` (no consumer), `jitshm`/`blockpool`/`mmap_dmem` (gated).

---

## 6. Oct-27 fix-oracle result

Canonicalised callee-multiset diff over the 403 changed function pairs
(`stage2.pkl` exact map + 15 explicit helper shifts). 18 pairs differ in a
lifetime helper:

| 14.00 | Oct | delta | reading |
|---|---|---|---|
| `0x80cf3a70` notify | `0x80cf6000` | +fhold/fdrop | **netcontrol fix** (rank 4) |
| `0x80cf3dc0` unregister | `0x80cf6520` | +fdrop | netcontrol slot owns a file now |
| `0x80cf3e90` clear-by-socket | `0x80cf6520` | +fdrop | same |
| `0x805b81f0` AIO delete | `0x805b86a0` | free multiset rewrite + `crfree` | token/identity fix (rank 5) |
| `0x805b8ae0`/`0x805b9f80`/`0x805b98f0`/`0x805ba970`/`0x805bcef0` | shifted | frees moved into helpers | AIO object-layout refactor, no new ref |
| `0x8081e850`, `0x8087e4a0` | `0x8081f7a0`, `0x8087f6e0` | **+free** | app-mount leak fix (14.00 leaks; no UAF) |
| `0x80b9c750` | `0x80b9de90` | **+uma_zfree** | UNIX/SCM leak fix (no UAF) |
| `0x80738d10`→`0x807392b0` | — | −fdrop | netcontrol-family unregister/register split |
| `0x80911d40`, `0x80db1c50`, `0x80db2200` | shifted | −vrele | vnode refactor (Ghidra split/merge) |
| `0x80e62dd0`, `0x80db1100`, `0x80db3b30`, `0x80db1db0`, `0x8081d3c0`, `0x80c12e90` | shifted | +wakeup | lock/wakeup restructure, no ref change |

**Conclusion:** outside netcontrol and AIO, the Oct build only *adds* frees
(leak fixes). It does not remove a free or add a reference anywhere else in the
397-function residual set. So if the 14.00 replacement is a stale-field bug,
Sony had not fixed it by Oct 27 — the oracle cannot point at it; only the
structural scans can.

---

## 7. What this means for the 14.00 replacement

* The bagagwa stage (waiter node on the heap, freed, then waker touches it) is
  gone: `aio_multi_wait` puts waiter nodes on the caller stack
  (`subagent_aio_sony.md` §6.5) and the AIO object is serialised by both the
  request mutex and the id-entry `sx`. The residual AIO hazard is the
  *identity* gap, not the waiter node.
* The surviving "pointer in a shared structure, freed, field not cleared, later
  load" instances are all on **`struct socket`**, because the socket peer link
  (`cmd 0x20000024`) is a deliberate bare bidirectional pointer with **no
  reference on either side** — the same design that produced the netcontrol
  notify bug. Nothing in the file/filedesc, vnode/mount, pipe, sockbuf/inpcb or
  proc/ucred families reproduces it: those either hold a reference
  (`fde_file`, `kn_fp`, `v_mount`, `v_object`), clear the field at free
  (`v_pollinfo`, `inp_options`, `pipe_sigio`, `so_sigio`, `kn_fp`), or cannot
  free while a syscall holds the holder (`sb_mb`).
* If the goal is a *write* primitive, `so_peer` still gives a fixed 2-byte
  write plus a mutex lock on a reclaimed socket. If the goal is a *control-flow*
  primitive, the `so_upcall` call is the only function-pointer use, and it is
  gated by `M_ZERO` reclaim + the dead accept filter.
* A stronger version would need a socket-zone reclaimer that leaves
  `+0x190` non-NULL and `+0x178 & 0x1bc` set. The only in-kernel writer of
  `so_upcall` is the accept-filter path; `SO_ACCEPTFILTER` is stubbed. That is
  the next thing to verify if this lane is reopened (a way to set `so_upcall`
  from userland would turn rank 1–3 into a CFI-checked indirect call).

---

## 8. Probe recommendations

No new boot is justified by this pass alone. If the socket-peer lane is to be
continued, the existing `probe109` oracle (`shutdown(driver, SHUT_RDWR)` writes
`0xa5` into `peer+0x76`, read back with `getsockopt(peer, SO_ERROR)`) is still
the correct positive signal. Two additions would raise the value:

1. **Confirm the window is wider in `0x80b2d7c0` than in `0x80715b40`.** Drive
   `sorwakeup` from a receiver thread (`recvmsg` on a socket pair with a large
   `sb_hiwat`), close the peer from another thread, and sample `SO_ERROR` as in
   probe109. Expected positive: `val == 0xa5` without the `0x80715b40` timing
   constraints. This is still a race; panic risk is the same as probe109.
2. **Probe whether any reachable option can install `so_upcall`.** Check
   `SO_ACCEPTFILTER` again through the bit-23 setsockopt bypass
   (`AGENT.md` §5.3): the option handler is stubbed for the *normal* path, but
   the bypass only clears the policy bit; if the handler ever reaches
   `accept_filt_setopt` the `so_accf` path at `0x80715bbb` becomes live. This is
   a reachability question with a clear signal (`setsockopt` return code), not
   a memory-corruption probe.

Do **not** run `free_stack`, `imo_grow`, `physhm`, or the kqueue EVFILT −15
detach race; all are closed in `AGENT.md` §6 / §11.

---

## 9. Reproduction

```sh
cd .

# field index (once; ~31 s)
python3 /tmp/opencode/index.py          # -> /tmp/opencode/idx.pkl

# per-offset access list, reachable set (depth 6)
python3 /tmp/opencode/fld.py 0x448      # so_peer
python3 /tmp/opencode/fld.py 0x190      # so_upcall

# lock-drop-then-use detector (45 events)
python3 /tmp/opencode/lockdrop2.py

# Oct-27 lifetime-helper callee diff (18 pairs)
python3 /tmp/opencode/diffcallee.py

# disassemble any cited site
python3 research/kd.py 0xffffffff80715b40 120
```

Addresses are 14.00 VAs; Oct equivalents are in the text where relevant. All
scratch scripts live under `/tmp/opencode/` and are not part of the repository.
