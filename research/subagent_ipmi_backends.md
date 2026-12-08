# Static audit — `ipmimgr_call` command dispatch and RPC backends, PS5 14.00

**Status:** research note, 2026-11-29/30. Static only: no hardware, no commits, no publishing.
**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, unslid, `TEXT_BASE 0xffffffff80210000`,
file offset = VA − `0xffffffff80210000` + `0x10000`), `dump/sysent_1400.csv`.
**Syscall:** 622 / `0x26e`, handler `0xffffffff809eb760`.
**Question:** the wrapper was already audited safe (`research/subagent_length_surfaces.md` §6). This
note covers the ~50 backends: how `cmd` selects one, what each one does with the `0x40`-byte
user struct and `arg1`, and whether any is a deterministic kernel write / type confusion, with the
top candidates confirmed or the reachable set exhausted.

Method: full dispatch recovered from the Ghidra decompilation of `0xffffffff809eb760`
(`dump/tmp_audit/out/ffffffff809eb760.c`), then every backend entry point decompiled
(`dump/tmp_audit/out/ffffffff80*.c`) and every length/pointer site re-read in `objdump -D -b binary
-m i386:x86-64 --adjust-vma=…` because the decompiler drops/misplaces arguments at the
`0x3a7xxx` thunks (see §3.1).

---

## 0. Bottom line

1. **The dispatch is fully recovered** — 69 dispatched `cmd` values mapping to 69 distinct backend
   functions (42 ungated, 27 behind the authid bitmap), plus 24 `cmd` values with no case
   (they fall to the default and return status `0xffffffff` without touching user memory). Table
   in §2.
2. **The authid bitmap is not the real access-control boundary.** Every backend that touches user
   memory first resolves at least one ipmimgr handle with `referIpmiCB` (`0xffffffff80816b10`),
   and handles can only be created by **cmd 0** (`0x8001`, server), **cmd 2** (`0x8004`, client) and
   **cmd 4** (`0x8002`, session). All three are policy-gated (§4.1): cmd 0 requires one of five Sony
   system authids (`0xffffffff80811260`) and a `cred+0x60` bit-62 test; cmds 2/4 require a
   pre-existing server handle owned by the caller. With no handle, every backend returns `2`
   (`ENOENT`) from `referIpmiCB` before any copy. So for a normal `uid 1` WebContent process the
   whole backend set is *object-gated*, not merely "authid-ungated".
3. **No ungated backend has an unbounded user length, count, offset or stride.** All user memory
   moves through `copyin` / `copyout` / `copyinstr`, which range-check. The count*stride copies
   (`0x241/0x242/0x243/0x232/0x320`) are all capped at 10 and exactly fill their stack buffers.
   The event-flag index (`0x490…0x493`) is bounded by `session+0x190`.
4. **Two code-level weaknesses are worth carrying forward** (§5), both requiring an ipmimgr peer
   packet or a system-owned handle, so **neither is a WebContent primitive today**:
   * **C1** `0x201` reply path (`0xffffffff809f0390`): a packet-supplied index at header `+0x18`
     selects `session + 0x47c/0x488/0x608 + idx*stride` with **no bounds check**, and writes
     seven attacker-chosen fields there. Missing check confirmed; reachability of a bad index is
     a hypothesis (the legit producer echoes a kernel-assigned slot <= `session+0x58`).
   * **C2** `0x201` event `0x40`: `releaseIpmiCB(*(u32 *)(packet+0x0c), 0x8004, 0)` with **no
     matching refer in the handler** (the `0x10` handler at `0xffffffff809efaf0` does a balanced
     refer+release of the same field). Unbalanced release confirmed; the value is the sender's own
     client kid (kernel-generated), so it is self-only, not spoofable by the receiver.
5. **Nothing here is a bootable candidate.** Details, addresses and the explicit negatives follow.

---

## 1. The dispatch, the gate, and the ABI

### 1.1 ABI (unchanged from the wrapper audit, restated for the table)

```
ipmimgr_call(u32 cmd, u32 arg1, u64 out_status_ptr, u64 in_ptr, u64 in_len, u64 unused)
```

`uap` is the kernel-side arg array; the handler reads
`cmd = uap[0]`, `arg1 = uap[2]`, `out_status = uap[4..5]`, `in_ptr = uap[6]` (bytes +0x18),
`in_len = uap[8]` (bytes +0x20):
`0x809eb782`/`0x809eb786`/`0x809eb789`/`0x809eb78d`/`0x809eb791`.
`in_len <= 0x40` is enforced at `0x809eb7a5`, else `copyout(status = 0x800e0001)`.
The `0x40`-byte stack struct `[rbp-0x70, rbp-0x30)` is `memset` at `0x809eb86f` and the canary is
`local_38 = DAT_ffffffff83b5c310`. Every copy-in site passes the already-checked `in_len`
(one site, cmd `0x10`, additionally requires `in_len == 0x40 && in_ptr != 0`, `0x809ebf73`).
Bytes beyond `in_len` stay zero, so a short `in_len` is a cheap way to send a struct with zeroed
tail fields.

`status` is copied out only when the backend returns 0 (`0x809eb7ae` → `copyout(&status, uap+0x10, 4)`)
or on the gate-failure/default path (`switchD_…_caseD_401`). On backend error the internal status
becomes the syscall return value and *no* copyout happens — that is the classifier used in §6.

### 1.2 The gate — exact predicate

```
0x809eb80e  cmp  cmd, 0x271
0x809eb815  jae  0x809eb8xx          ; cmd >= 0x271: only 0x271/0x372/0x473 are gated
0x809eb822  lea  uVar1, [cmd - 0x100]
0x809eb828  cmp  uVar1, 0x34
0x809eb82b  jae  no_gate             ; cmd outside 0x100..0x133 -> no gate
0x809eb82d  movabs rax, 0xf8fff000000d5
0x809eb837  bt   rax, uVar1          ; set -> authid A, else authid A or D
0x809eb83b  movabs rdx, 0x600000000000 ; bits 45/46 -> cmd 0x12d / 0x12e (A or C)
```

Decoding the two bitmaps (`bit i` for `cmd = 0x100+i`):

| group | commands | required |
|---|---|---|
| bitmap 1 set | `0x100 0x102 0x104 0x106 0x107 0x120…0x12b 0x12f 0x130 0x131 0x132 0x133` | authid A (`808110a0`) **or** authid D (`80810fd0`) |
| bitmap 2 set | `0x12d 0x12e` | authid A **or** authid C (`80811060`) |
| special | `0x271 0x372 0x473` | authid A or C, else authid E (`808110e0`) |
| **no gate** | everything else | — |

Failure writes `status = 0x8002004e` and returns it without calling a backend.

**Correction to the earlier note.** "Commands above `0x301` skip the authid gates" understates the
ungated set. The ungated set is *all* commands except `0x100…0x133`, `0x271`, `0x372`, `0x473`.
That includes `cmd 0…5`, `0x10`, and the whole `0x201…0x255` connect/send/receive/session family —
i.e. the most interesting backends are in fact reachable without an authid gate. They are gated
instead by handle existence (§4.1).

### 1.3 Backend call shapes

Three shapes occur, and they determine whether the backend sees the `0x40` struct at all:

| shape | backends | note |
|---|---|---|
| `f(td, arg1, buf, &status)` | most | full access to `arg1` and the user struct |
| `f(td, arg1, &status)` | `0x001 0x003 0x005 0x303 0x520`, `0x12e` (no args at all) | struct never read; `buf` is left zeroed |
| `f(arg1, buf, &status)` | `0x100 0x102 0x104 0x106 0x107 0x122 0x123 0x124 0x125 0x126 0x127 0x128 0x12a 0x12f 0x130 0x131 0x132 0x133 0x463…0x46b` | no `td`; cannot log/raise |

`0x12d` is special: it does `copyin` but then passes only `buf[0]` (a scalar) to
`0xffffffff80e28140`; `0x12e` does no copy-in and no argument use.

---

## 2. Command table

`kid-type` = the kind passed to `referIpmiCB`. "copy" lists only *user* memory movement.
All entries are ungated unless the gate column says otherwise.

| cmd | backend | arg1 / struct fields used | copyin | copyout | gate | verdict |
|---:|---|---|---|---|---|---|
| `0x000` | `808fbd60` | `+0x08` name (copyinstr 0x19), `+0x10` options {`u64 a`, `u64 b`, `u64 c`, `u32 d`, `u32 e`, `u32 f`, …}` 0x38 | 0x19 + 0x38 | — | **authid set** (§4.1) | creates `0x8001` server; all option fields range-checked (`<0x39`, `<0x100001`, `<0x2001`, `<2`×3) → safe |
| `0x001` | `80c7d430` | `arg1` only | — | — | none | one-line wrapper → `80c7b9c0(arg1, cred, 1)` |
| `0x002` | `808fc840` | `+0x08` name (0x19), `+0x10` struct 0x150 | 0x19 + 0x150 | — | none | client connect; `memset(0x150)` then fixed 0x150 copy, `local_1c8 < 0x151` check → safe |
| `0x003` | `80c7d470` | `arg1` only | — | — | none | → `80c7c5c0` |
| `0x004` | `8059fd40` | `+0x08` 0x10 struct `{u64 f, u64 g}`, `buf[0]` stored at `connreq+0x48` | 0x10 | — | needs `0x8001` | session create; channel counts come from the kernel connect-request object (§4.1.1) |
| `0x005` | `804a1ce0` | `arg1` only | — | — | none | → `804a06c0` |
| `0x010` | `80e2ac00` | `arg1` = trace type `0x1f00…0x1f05`; `+0x00`, `+0x08`, `+0x10`, `+0x18`, `+0x24` | `in_len == 0x40` required | — | none | "put trace data"; `bcopy 0x19` from `+0x08` into a 0x20 stack buffer → safe; all values go to a trace ring |
| `0x100` | `809460c0` | | | | A/D | not audited (gated) |
| `0x102` | `80946350` | | | | A/D | not audited |
| `0x104` | `80946370` | | | | A/D | not audited |
| `0x106` | `80946390` | | | | A/D | not audited |
| `0x107` | `80946620` | | | | A/D | not audited |
| `0x120` | `80e29660` | | | | A/D | not audited |
| `0x121` | `80e29900` | | | | A/D | not audited |
| `0x122` | `80946640` | | | | A/D | not audited |
| `0x123` | `80946660` | | | | A/D | not audited |
| `0x124` | `809468c0` | | | | A/D | not audited |
| `0x125` | `80947250` | | | | A/D | not audited |
| `0x126` | `80947400` | | | | A/D | not audited |
| `0x127` | `80947580` | | | | A/D | not audited |
| `0x128` | `80947810` | | | | A/D | not audited |
| `0x129` | `80e2b360` | | | | A/D | not audited |
| `0x12a` | `809492a0` | | | | A/D | not audited |
| `0x12b` | `80e2b760` | | | | A/D | not audited |
| `0x12d` | `80e28140` | `buf[0]` scalar only | `in_len` | — | A/C | scalar handler, no pointer |
| `0x12e` | `80e28330` | *none* (no copyin, no args) | — | — | A/C | returns a global value as status |
| `0x12f` | `80947b60` | | | | A/D | not audited |
| `0x130` | `80947d80` | | | | A/D | not audited |
| `0x131` | `80948390` | | | | A/D | not audited |
| `0x132` | `80948540` | | | | A/D | not audited |
| `0x133` | `80948790` | | | | A/D | not audited |
| `0x201` | `809ec620` | `q0`=out 0x150, `q1`=size, `q2`=out 0x18, `q3`=flag ptr | 4 | 4 / 0x18 / 0x150 | none | biggest backend, `syscallReceivePacket`; §4.3, 5.1, 5.2 |
| `0x202` | `80d8fe00` | `buf[0]` must be `1`; `+0x08` and `+0x10` must be 0 | — | — | none | allocates one connect-request node, `uma_zalloc(0x83f65378)`; no user length |
| `0x212` | `805a0ef0` | `buf[0]` status (trace) | — | — | none | send connect response; object-only; owner-tid + peer-pid checked → negative |
| `0x222` | `804a1d20` | `buf[0]` status | — | — | none | send disconnect response; requires `cb->peer_pid == curpid` and `cb->owner_tid == curtid` → negative |
| `0x232` | `80caf1c0` | `u32@0x04` n(<11), `q@0x08` ptr, `u32@0x10` mode(<2) | `n*0x18` ≤ 0xf0 | — | none | stack `local_128..local_118[28]` = 0xf0 exactly → safe |
| `0x241` | `804c83e0` | `q@0x10` n(<11), `q@0x18` ptr, `q@0x20` != 0, `s32@0x28` mode(<2) | `n*0x10` ≤ 0xa0 | — | none | buffer 0xa0 exactly → safe |
| `0x242` | `804c9720` | `u32@0x0c` n(<11), `q@0x10` ptr, `u32@0x18` mode(<2) | `n*0x10` ≤ 0xa0 | — | none | buffer ends at canary → safe |
| `0x243` | `804ca320` | `u32@0x10` n(<11), `q@0x18` ptr, `q@0x08` != 0, `s32@0x20` mode(<2) | `n*0x18` ≤ 0xf0 | — | none | explicit `memset(0xf0)` → safe |
| `0x251` | `80d6a980` | `u32@0x00`, `q@0x08`, `q@0x10`, `q@0x18`, `q@0x20` flag ptr | 4 | 4 | none | getMessage by channel; `param_6+8` overflow-checked, size compared to payload → safe |
| `0x252` | `80d6b3c0` | internal only (flag is a local) | — | — | none | no user pointer |
| `0x253` | `80d6b430` | `u32@0x00`, `q@0x08` data, `q@0x10` len(<0x7fff9), `q@0x18` flag ptr | 4 | 4 | none | sendMessage; payload copy via `writeChannelData(...,is_user=1)` |
| `0x254` | `80d6bb00` | internal only | — | — | none | no user pointer |
| `0x255` | `80d6bb60` | — | — | — | none | `return 0x4e` — stub |
| `0x271` | `80e29e10` | | | | A/C + E | not audited (gated) |
| `0x302` | `809edbf0` | `q0` = out u32 ptr | — | 4 | none | client pid by session kid → safe (range-checked copyout) |
| `0x303` | `8059f9d0` | `arg1` only | — | — | none | sets `session+0x20 |= 0x10`, wakes the session |
| `0x310` | `8049f720` | prior audit: `buf[0]` user ptr → `804a0120` | — | — | none | bounded (all payload via helpers) |
| `0x320` | `80cad260` | `u32@0x04` n1(<11), `q@0x10` ptr1, `u32@0x08` n2(<11), `q@0x18` ptr2, `s32@0x28` mode(<2) | `n1*0x10` ≤ 0xa0 + `n2*0x18` ≤ 0xf0 | — | none | sync method invoke; both buffers exact → safe |
| `0x372` | `80e2a9b0` | | | | A/C + E | not audited (gated) |
| `0x400` | `8059d9a0` | `{u64 handle, u64 len, u64 ptr, u64 user_ptr}`, len 1..0x2000 | 4 | — | none | prior audit: bounded |
| `0x444` | `804c9180` | `buf[0]` trace only | — | — | none | session teardown; slot index compared to `0x280`/stride loop → safe |
| `0x456` | `80d6bb70` | as `0x251` | 4 | 4 | none | getMessage by session kid → safe |
| `0x457` | `80d6c3f0` | `u32@0x00`, `q@0x08` out, `q@0x10` out8 ptr, `q@0x18` size | — | 8 | none | `80d6b380` is `copyout(…,8)`, range-checked |
| `0x463` | `809edf10` | `q0` = out u32 ptr | — | 4 | none | client pid by transport handle |
| `0x464` | `809ee310` | `q0` = out u32 ptr | — | 4 | none | same shape |
| `0x465` | `809ee710` | `q0` = out u64 ptr | — | 8 | none | refers `0x8001`, copies one 8-byte field |
| `0x466` | `809eeab0` | `q0` = out u64 ptr | — | 8 | none | same shape |
| `0x467` | `809eed30` | `q0` = out u64 ptr | — | 8 | none | same shape |
| `0x468` | `809ef010` | `q0` = out u64 ptr | — | 8 | none | same shape |
| `0x469` | `809ef300` | `q0` = out u32 ptr | — | 4 | none | same shape |
| `0x46a` | `809ef5e0` | `q0` = out 0x19 ptr | — | 0x19 | none | copies the session name block |
| `0x46b` | `809ef840` | `q0` = out 0x19 ptr | — | 0x19 | none | same shape |
| `0x473` | `80e2ab00` | | | | A/C + E | not audited (gated) |
| `0x490` | `809cd020` | `buf[0]` index, `+0x08` flags, `+0x10` wait mode, `+0x18` out8, `+0x20` out4 (timeout) | 4 | 8 + 4 | none | waitEventFlag; `idx < session+0x190` → safe |
| `0x491` | `809cdfd0` | `buf[0]` index, `+0x08`, `+0x10` (mode), `+0x18` out8 ptr | — | 8 | none | pollEventFlag; same bound → safe |
| `0x492` | `809ce4b0` | `buf[0]` index, `+0x08` flags, `+0x10` out4 ptr | — | 4 | none | cancelEventFlag; same bound → safe |
| `0x493` | `809ced60` | `buf[0]` index, `+0x08` flags | — | — | none | clearEventFlag; same bound → safe |
| `0x520` | `804a22f0` | `arg1` only | — | — | none | object-only teardown; ≤2 releases per path → negative |

Unhandled (default → `status = 0xffffffff`, return `0xffffffff`): `0x006…0x00f`, `0x011…0x0ff`
(except the listed ones), `0x101 0x103 0x105 0x108…0x11f 0x12c`, `0x203…0x211`, `0x213…0x221`,
`0x223…0x231`, `0x233…0x240`, `0x244…0x250`, `0x256…0x270`, `0x272…0x301`, `0x304…0x30f`,
`0x311…0x31f`, `0x321…0x371`, `0x373…0x3ff`, `0x401…0x443`, `0x445…0x455`, `0x458…0x462`,
`0x46c…0x472`, `0x474…0x48f`, `0x494…0x51f`, `>0x520`. Note `0x12c` (300 decimal) is *not* a
handler — it appears only in the "no-op" case list.

---

## 3. Helper semantics that the audit depends on

| Address | Meaning | Evidence |
|---|---|---|
| `0xffffffff80816b10` | `referIpmiCB(kid, kind, &out, pid_mask)`: lookup `(kid,kind)` in `DAT_8277e210`; reject if `cb[1]==1` (dying) or `pid_mask != 0x7ffffff && pid_mask != cb[4]`; else `*cb += 1`. Returns 0 / 2 (ENOENT) / 3. **Never panics.** | `ffffffff80816b10.c` |
| `0xffffffff80816bd0` | `releaseIpmiCB(kid, kind, flag)`: lookup; **ENOENT → `80ec4900(...)` which does not return (panic path)**; `refCount==0` → also panic; refcount-- ; on 0 → remove + type destructor (`0x8001`→`80c7b8f0`, `0x8002`→`8049f6b0`, `0x8004`→`80c7b960`, `0x8008`→`805a7c70`) + `80816420` | `ffffffff80816bd0.c` |
| `0xffffffff808164a0` | `createIpmiCB(kind, name, &kid, &obj)`: kind must be `0x8001/2/4/8` (bitmap `0x8b`); `uma_zalloc`; `refCount=1`; `pid = curproc->pid`; `kid = ++DAT_ffffffff8392a0c8` (**global sequential counter**) | `ffffffff808164a0.c` |
| `0xffffffff805a7a20` | `readChannelData(dst, ch, off, len, is_user)`: requires `off+len <= ch[0x10]`, walks 0x1f8-byte pages; `is_user!=0` → `copyout`, `==0` → `memcpy` | `ffffffff805a7a20.c` |
| `0xffffffff805a7bc0` | thunk: `mov $1,%r8d; jmp 805a7a20` → **copyout** path | `3a7bc0` |
| `0xffffffff805a7a10` | thunk: `xor %r8d,%r8d; jmp 805a7a20` → **kernel memcpy** path | `3a7a10` |
| `0xffffffff805a7870` | `writeChannelData(ch, off, src, len)` kernel→kernel | used for packet headers |
| `0xffffffff805a7bb0` | `writeChannelData(ch, off, uva, len)` with copyin | `3a7bb0` |
| `0xffffffff80d6b380` | `copyout(kva, uva, 8)` (2-arg thunk) | `ffffffff80d6b380.c` |
| `0xffffffff80ec4900` | formatted log then non-returning fault (`invalidInstructionException`) — treat as **panic** | every call site |

### 3.1 Decompiler trap

`readChannelData`'s 5th argument is set by the *thunk*, not by the caller:
`0x805a7bc0` forces `is_user=1` and `0x805a7a10` forces `is_user=0`. Ghidra prints
`FUN_ffffffff805a7bc0(param_4, msg, 8, len)` with only four arguments, which reads like an
unsafe `memcpy(dst=user_ptr, …)`. It is not: the thunk supplies `r8d=1` and the function uses
`copyout`. Any future pass over this code must check the thunk before flagging a direct
user-pointer write.

---

## 4. Audit of the ungated backends

### 4.1 The real gate: handle existence

`createIpmiCB` (`0xffffffff808164a0`) is called from exactly three places in the whole image:

| call site | kind | reached from |
|---|---|---|
| `0xffffffff808fbd60` line 124 | `0x8001` (server) | **cmd 0 only** |
| `0xffffffff8059fd40` line 246 | `0x8002` (session) | **cmd 4 only** |
| `0xffffffff808fc840` line 165 | (client `0x8004`) | **cmd 2 only** |

and cmd 0 is policy-gated twice before that call:

```
808fbdb9  call 0xffffffff80811260          ; authid predicate
808fbdc3  cmp eax,1 ; je -> return 0x4e    ; denied
...
808fbe05  call 0xffffffff80ae03f0(name,"Sce",3)   ; prefix test
808fbe0c  call 0xffffffff80810f20          ; (cred[0x60] >> 62) & 1
```

`0xffffffff80811260` accepts only:

```
base = 0x4800000010000004      ; cred[0x58]
set  = { base, base+0xd, base+0xe, base+0xf }   (bitmap 0xe001)
   or  cred[0x58] == 0x4800000000001010
```

Those are Sony system authids. A `uid 1` WebContent process does not hold one, so **cmd 0 fails and
no `0x8001` handle exists**; cmd 4 and cmd 2 then fail at their own `referIpmiCB(0x8001)` with
`2` (ENOENT). Every other backend starts with a `referIpmiCB` on `0x8001/0x8002/0x8004`, so all of
them exit at `if (iVar == 0)` with status `2` before touching user memory.

That is the honest reachability answer: the backend set is *not* reachable from WebContent today,
even though 42 of its 69 entries carry no authid gate. The "no gate" finding is a policy statement
about the bitmap, not a reachability result.

The two no-pid-filter refer sites (`0x212`, `0x222`, `0x201`'s event kid — mask `0x7ffffff`) do not
reopen this, because they add in-object checks:

* `0x222` requires `cb->peer_pid (obj+0x3c) == curproc->pid` **and** `cb->owner_tid (obj+0x4c) ==
  curthread->td_tid` before doing anything (`0xffffffff804a1d20` lines 49–58).
* `0x212` requires `cb->owner_tid == curthread->td_tid` (`0xffffffff805a0ef0` line 463).
* `0x201`'s event-derived kid comes from the event object, not from user memory.

So guessing a foreign kid (they are sequential, `DAT_ffffffff8392a0c8`) is not sufficient.

#### 4.1.1 cmd 4's channel loops (worth recording)

`0xffffffff8059fd40` copies a 0x150-byte `ConnectRequest` block from the kernel connect-request
node (`809f0720` → `memcpy(dst, node+0xf, 0x150)`) and then loops on three counts taken from that
block (`+0x08` = ScCh count, `+0x20` = AcCh count, `+0x40` = MQCh count) writing channel handles
into fixed 16-entry stack arrays (`local_b8..local_80`, `local_178[0x20..]`, `local_178[0..]`).
There is **no cap on those counts in this function**. They are not user bytes, though: the node is
built by the IPMI peer side of the handshake, and the arrays are shadowed later by the session
object's own `+0x58`/`+0x70`/`+0x88` counts when the handles are copied into the session
(`0x805a0dxx`). This is a latent robustness gap (a hostile connect-request producer with >16
channels would smash the canary), but it needs a peer that can emit a ConnectRequest, i.e. a
system-side server. Recorded for a future firmware diff; not a WebContent primitive.

### 4.2 `0x10` — `0xffffffff80e2ac00` (trace data)

Requires `in_len == 0x40 && in_ptr != 0`. `arg1` selects a trace record type `0x1f00…0x1f05`.
Reads `buf[0..3]` (u16/u32), `+0x08`, `+0x10`, `+0x18`, `+0x24` and passes them to the trace
formatter `0xffffffff80e27f40`; `bcopy(&local_58, buf+8, 0x19)` copies a 0x19-byte name into a
0x20-byte stack buffer. Nothing is written back to user memory. **Safe** (a trace-content/format
question at most).

### 4.3 `0x201` — `0xffffffff809ec620` (`syscallReceivePacket`)

Args: `q0` = user buffer for a 0x150-byte record, `q1` = that buffer's size, `q2` = user buffer for
a 0x18-byte status record, `q3` = user pointer for a 4-byte in/out flag.

Shape: `referIpmiCB(kid, 0x8001)`; loop `getMessage`-style dequeue of one event object
(`0x805a9150/0x805a97f0`), dispatch on the *event* type, then either copy out (event 1) or hand off
to `0xffffffff809efaf0` (event 0x10), `0xffffffff809eff10` (0x30/0x50/0x60) or the inline 0x40
branch.

All user destinations are `copyout` (range-checked, `< 0x800000000000`). The packet length used for
the payload copy is the channel message length, and `readChannelData` re-checks `off+len <=
ch[0x10]`, so a bad size yields error `0xc`, not an overrun. **No OOB write found.** Two
semantic weaknesses are in §5.

### 4.4 Object-only backends (no user memory at all)

`0x001 0x003 0x005 0x212 0x222 0x252 0x254 0x303 0x444 0x520`. These take only `arg1` (a kid) and
optionally `buf[0]` as a trace/status value. Refcounts were checked per path:
`0x222` 2 refer / 2 release (separate phases), `0x520` 2/3 (mutually exclusive paths),
`0x212` 3/4 (mutually exclusive), `0x444` 1/1, `0x303` 1/1, `0x201` 3/8 (error paths reuse the
same release, each path releases at most its own refers plus the §5.2 anomaly). No double-release
of the *same* kid on a single path was found apart from §5.2.

### 4.5 count×stride copies — all capped at 10

| cmd | check | copy | destination | exact fit |
|---:|---|---|---|---|
| `0x232` | `n(buf+4) < 0xb`, `mode < 2` | `n*0x18` | `rbp-0x128` … 0xf0 | yes (`local_128[16]+local_118[28]`) |
| `0x241` | `n(buf+0x10) < 0xb`, `mode < 2` | `n*0x10` | `rbp-0x108` … 0xa0 | yes (`local_108`+`local_100[19]`) |
| `0x242` | `n(buf+0x0c) < 0xb`, `mode < 2` | `n*0x10` | `rbp-0xd8` … canary | yes |
| `0x243` | `n(buf+0x10) < 0xb`, `mode < 2` | `n*0x18` | `rbp-0x128`, `memset(0xf0)` | yes |
| `0x320` | `n1(buf+4) < 0xb`, `n2(buf+8) < 0xb`, `mode < 2` | `n1*0x10` + `n2*0x18` | `rbp-0xd8` (0xa0) + `rbp-0x1c8` (0xf0) | yes |

Each loop that later walks the copied array uses the **same** count variable it validated with
(e.g. `0x804c83e0` line 118 `uVar11 = *(uint *)(param_3 + 2)` re-reads the same field; `0x804c9720`
line 71, `0x804ca320` line 78, `0x80caf1c0` line 71, `0x80cad260` lines 52–53/…). The per-entry
lengths are then compared against the session's own limits (`session+0x60/0x68/0x78/0x80`), never
trusted.

### 4.6 event-flag family — index bound

`0x490/0x491/0x492/0x493` (`809cd020 / 809cdfd0 / 809ce4b0 / 809ced60`) all do:

```
idx = buf[0]                                  ; u32
if (*(u32 *)(session + 0x190) <= idx)  -> EINVAL   ; 0x809cd020 line 95, 0x809cdfd0 line 52,
                                                   ; 0x809ce4b0 line 54, 0x809ced60 line 55
lVar = idx * 0x20                             ; 64-bit, zero-extended u32
... session + 0x1c0/0x1c8/0x1d0/0x1d4 + lVar
```

The array is `{+0x1c0: list head, +0x1c8: u64 flags, +0x1d0: int waiter count, +0x1d4: u8 attr}`
with 0x20 stride and count at +0x190. Bounded. The 0x492 handler also writes the user-supplied
`u64` flags into `+0x1c8` — in bounds.

### 4.7 getMessage/sendMessage family

`0x251/0x253/0x456/0x457` share `0x80d6aa90` / `0x80d6b530` / `0x80d6bc70`. The only user
pointers are (a) the 4-byte flag word, (b) the payload buffer. Both go through the
`copyin`/`copyout` helpers. Length handling:

* `0x251/0x456` (`0x80d6aa90`): `param_6` (buffer size) must satisfy `param_6 < 0xfffffffffffffff8`
  before `param_6+8` is passed as the channel size (no wrap), then `if (param_6 < payload_len)
  -> error`. `payload_len` is `u32 - 8` under a `>= 8` test.
* `0x253` (`0x80d6b530`): payload length `< 0x7fff9`, `(int)param_5 + 8` cannot truncate.
* `0x457` (`0x80d6bc70`): same `0xfffffffffffffff7` guard, `payload_len <= param_6`.

No kernel-side write; the destination of every payload copy is the user pointer and the helper
rejects a kernel-range destination.

### 4.8 Small fixed-size copyouts

`0x302 0x463 0x464 0x465 0x466 0x467 0x468 0x469 0x46a 0x46b` copy a fixed 4 / 8 / 0x19 bytes to
`*(u64 *)buf` (`buf[0]`). `copyout` range-checks `uva+n`; the sources are session/channel fields.
`0x46a`/`0x46b` disclose 0x19 bytes of the session name block — intended API, not uninitialised
(the name is `memcpy`'d at create time).

---

## 5. Ranked candidates

Ranked by deterministic kernel-write / type-confusion value, with confidence split explicitly.

### C1 (highest) — `0x201` reply path: unchecked packet index drives a 7-field OOB write

**Confirmed code fact.** `0xffffffff809f0390` (called from `0xffffffff809efaf0`, event `0x10`):

```
iVar7 = referIpmiCB(*(u32*)(pkt+0x0c), 0x8002, &cb, pid_mask=0x3ffffff);
...
lVar10 = (long)*(int *)(pkt + 0x18);        ; signed 32-bit index, NO bounds check
if (flags(pkt+8) | 0x10) == 0x53:           ; async reply
    *(u32*)(session + 0x608 + lVar10*0x28) = *(u32*)(pkt+0x1c);
    *(u32*)(session + 0x5fc + lVar10*0x28) = *(u32*)(pkt+0x20);
    *(u64*)(session + 0x600 + lVar10*0x28) = ktime;
    *(u32*)(session + 0x60c + lVar10*0x28) = *(u32*)(pkt+0x24);
    *(u64*)(session + 0x610 + lVar10*0x28) = *(u64*)(pkt+0x28);
    *(u32*)(session + 0x618 + lVar10*0x28) = curthread->td_tid;
    *(u32*)(session + 0x61c + lVar10*0x28) = 0;
else (0x51 sync reply):
    *(u32*)(session + 0x488 + lVar10*0x18) = *(u32*)(pkt+0x1c);
    *(u32*)(session + 0x47c + lVar10*0x18) = curthread->td_tid;
    *(u64*)(session + 0x480 + lVar10*0x18) = ktime;
```

Every offset is `session + base + sign_extended(u32) * stride`; the stored values include two
attacker-chosen u32 and one attacker-chosen u64 from the packet. Compare the *bounded* consumers of
the same arrays: `0xffffffff809ec620` walks them with `uVar19 < *(u32 *)(session+0x58)` (line 172)
and `+0x70` (line 207). `0x809f0390` has no such test — the guard read at `+0x608 + idx*0x28`
(`809f0390` line 35) is itself OOB before the writes.

**Hypothesis (not confirmed).** Whether `pkt+0x18` can be attacker-chosen. Its legitimate producer
(`0xffffffff80cad800`, cmd `0x320`) writes the index returned by
`0xffffffff80cafdb0` (`waitForFreeSyncChannel`), which scans `session+0x3b8` for a free slot with
`i < *(u32 *)(session+0x58)` and returns `0x10` if none — i.e. **kernel-assigned and in range**. The
reply builder (`0xffffffff804c83e0` at `3a2c8b78`, flags `0x43|0x53`) takes its header fields from
kernel structures (`r15`, `r13d`), which *look* like the stored request info and therefore an echo.
I could not prove that a non-system process can put an arbitrary value at `+0x18`: that needs the
ability to emit a raw `0x43/0x53` packet, which is the server side of the handshake (cmd 0, system
authid).

**Primitive if confirmed:** heap OOB write of 18/40 controlled bytes at
`session_object + 0x47c + idx*0x18` (or `+0x608 + idx*0x28`) — deterministic relative write with a
fully controlled offset and partial control of the data, on an object reached from an ungated
syscall. Highest-value candidate in this surface. Not a WebContent primitive as things stand.

### C2 — `0x201` event `0x40`: unbalanced `releaseIpmiCB` of a packet-header kid

**Confirmed code fact.** In the 0x40 branch of `0xffffffff809ec620`, the 0x30-byte packet header is
read at `7ed63e` (`readChannelData(&rbp-0x1b0, payload, 0, 0x30)`). The header layout is
`{u64 size, u32 type, u32 kid, ...}`. At `7ed89c`:

```
edi = *(u32 *)(rbp - 0x1a4)        ; = packet byte 0x0c
esi = 0x8004
call 0xffffffff80816bd0            ; releaseIpmiCB(kid, CLIENT, 0)
```

There is no `referIpmiCB` of that value anywhere in the handler. The analogous `0x10` handler
(`0xffffffff809efaf0`, `pkt+8 == 3`) does a balanced `referIpmiCB(pkt+0xc, 0x8004, 0x7ffffff)` then
`releaseIpmiCB(pkt+0xc, 0x8004, 0)`. `releaseIpmiCB` panics on ENOENT and on `refCount==0`, and
frees the object when the count reaches zero.

**Hypothesis / limits.** The value is the *sender's* client (`0x8004`) kid: the producer
`0xffffffff80cad800` writes `*(u32 *)(*(u64 *)(session+0x460) + 8)` into `header+0x0c`, not user
bytes. `releaseIpmiCB` performs **no ownership check at all** — it looks up `(kid, kind)` and
decrements/ frees — so the only thing preventing a cross-process kill is that the field is
kernel-generated from the sender's own session. A receiver therefore cannot spoof another
process's kid, and the effect is limited to decrementing the sender's own object (self-inflicted
underflow → premature free of your own session while other references exist). Note also the second
site `7ed57f`, taken when the user buffer is too small, reads the same slot *before* the header read
in that iteration (stale stack), so a first-iteration call there releases a garbage kid → possible
ENOENT panic (DoS) if a cookie happens to land on a table entry.

**Primitive if a peer packet can be forged:** refcount underflow / premature free of a `0x8004`
client object (UAF), or a deterministic panic via the ENOENT path. Both are cheap to detect, which
makes this the best *classifier* for a future hardware session (§6).

### C3 — DoS only, already excluded

`0x255` is a stub returning `0x4e`; the "unexpected event" and "unexpected type" branches in
`0x201`/`0x809efaf0` call `0x80ec4900` (panic) but only after a `referIpmiCB` success, which needs a
system handle.

### Not candidates (checked and rejected)

| lead | why rejected |
|---|---|
| `0x251/0x456` `param_6+8` overflow | `< 0xfffffffffffffff8` guard at `80d6aa90` line 57 / `80d6bc70` line 63 |
| `0x457` `param_5` as a kernel pointer | `0xffffffff80d6b380` is `copyout(kva,uva,8)` — range-checked |
| `0x212`/`0x222` cross-process kid (no pid mask) | owner-tid + peer-pid checks inside the object (§4.1) |
| `0x302` `*(u64*)buf` as a write address | 4-byte `copyout`, range-checked |
| event-flag index OOB | `idx < session+0x190` in all four handlers |
| `0x241/0x242/0x243/0x232/0x320` count overrun | cap 10, exact-fit buffers, same variable reused |
| `0x463…0x46b` uninitialised padding | sources are session fields, fixed sizes 4/8/0x19 |
| cmd 4 channel-count arrays | counts come from a kernel connect-request object, not user bytes; needs a peer |

---

## 6. Minimal trigger sketches

### 6.1 Safe reachability classifier (no panic, no write)

The cheapest way to separate "sandbox filter blocks the number" from "number reaches the backend,
object table empty":

```
ipmimgr_call(0x302,            // getClientPidBySessionKid
             0x41414141,       // bogus kid
             &status_out,      // 8-byte mapped buffer
             &flag_in,         // 8-byte mapped buffer, 4 bytes readable
             8, 0);
```

* filter blocks the number → `-1` (errno untouched, per the project rule).
* number allowed, no handle → backend `referIpmiCB` returns 2 → **syscall returns `2`**, no
  `copyout` (status buffer untouched).
* number allowed and a `0x8002` handle exists → 4-byte copyout and return `0`.

Same shape for `0x201`/`0x463`/`0x490` with `arg1 = 0x41414141` and `in_len = 8`: any non-`-1`
return proves the dispatcher was reached, and `2` proves the object gate is what stops it. This is
the measurement that would confirm §4.1 on hardware; it cannot corrupt anything because
`referIpmiCB` does not panic.

### 6.2 C2 shape (only if a session handle exists)

```
// session kid K from a successful cmd 0x004 (0x8002) and its client peer C (0x8004)
in = { q0: user_buf,          // 0x150-byte record destination
       q1: 0x1000,            // deliberately larger/smaller than the message
       q2: status_buf,        // 0x18
       q3: flag_ptr };        // 4-byte in/out
ipmimgr_call(0x201, C, &status, &in, 0x20, 0);
```

with a `0x43/0x53` packet queued on the channel whose header `+0x0c` is a kid. Observables:
`releaseIpmiCB(0x%08x, 0x%08x), ENOENT` / `refCount=0` panic text (from
`0xffffffff80816bd0`'s format strings) means the release ran on an unknown/zero object; a clean
return with the status record filled means the release found a live object and decremented it.

For C1 the same call with a packet whose `+0x18` is `0x7fffffff` would produce a fault at
`session + 0x47c + 0x7fffffff*0x18` — deterministic panic, which is the cheapest confirmation that
the missing bound is real.

**Do not run any of 6.2 without a disposable target:** the ENOENT path is a panic, not an errno.

---

## 7. Explicit negatives

| Claim | Status |
|---|---|
| an ungated backend copies a user length into a fixed stack buffer | **false** — every count is capped (10) or fixed (0x19/0x38/0x150/0x40) and each buffer fits exactly |
| an ungated backend uses a user count as a loop bound without a cap | **false** — `0x490…0x493` bound by `session+0x190`; the `0x23x/0x24x/0x320` families cap at 10; `0x201` event loops are bounded by kernel counts |
| an ungated backend passes a user 64-bit value to `memcpy`/direct store as a kernel address | **false** — the only such values are `copyin`/`copyout` destinations, which range-check; `0xffffffff805a7bc0` is the copyout thunk |
| `releaseIpmiCB` can be reached with an attacker-chosen kid from a normal process | **false today** — all release sites are preceded by a successful refer in the same call, except C2, whose value is the sender's own (kernel-generated) client kid |
| the no-pid-filter refers allow cross-process object access | **false** — `0x212`/`0x222` add owner-tid / peer-pid checks inside the object |
| cmd 0 can be called by WebContent to bootstrap the object table | **false** — `0xffffffff80811260` accepts only `0x480000001000000{4,d,e,f}` and `0x4800000000001010` |
| commands above `0x301` are the ungated ones | **imprecise** — only `0x100…0x133`, `0x271`, `0x372`, `0x473` are gated; `0x201…0x255` are also ungated (but object-gated) |
| `0x12e` parses the user struct | **false** — no copyin, no arguments, returns `0xffffffff80e28330()` |
| `0x255` is an RPC backend | **false** — `return 0x4e` |
| there is kernel *memory corruption* reachable from WebContent here | **no evidence** — the surface is object-gated and every user length/pointer is helper-mediated |

Confirmed facts worth carrying into a later firmware diff:

* the gate bitmaps (`0xf8fff000000d5`, `0x600000000000`) and the three special commands;
* the `0x30`-byte packet header layout `{u64 size, u32 type/flags, u32 kid, …}` and the
  `0x18`-byte second header used by `0x80cad800`;
* `0x809f0390`'s missing `idx` bound (C1);
* the unbalanced release at `0x809ec620:7ed89c` versus the balanced pair in `0x809efaf0` (C2);
* `0x8059fd40`'s uncapped channel counts from the connect-request block.

---

## 8. Evidence index

| Item | Value |
|---|---|
| syscall / handler | 622 `0x26e`, `0xffffffff809eb760` |
| gate code | `0x809eb822`–`0x809eb869`, `0x809eb936`–`0x809eb95f` |
| copyin thunk / status copyout | `0xffffffff809ec5d0`, `0x809eb7ae`–`0x809eb7d2` |
| refer / release / create CB | `0xffffffff80816b10`, `0x80816bd0`, `0x808164a0` |
| authid predicate for cmd 0 | `0xffffffff80811260`; bit-62 `0xffffffff80810f20` |
| create sites | `808fbd60:124` (0x8001), `8059fd40:246` (0x8002), `808fc840:165` |
| channel helpers | `805a7a20` (+ thunks `805a7bc0` copyout / `805a7a10` memcpy), `805a7870`, `805a7bb0`, `80d6b380` |
| receive / reply | `809ec620`, `809efaf0`, `809eff10`, `809f0210`, `809f0390`, `809f0720` |
| message builders | `80cad800` (invoke), `80d6aa90`/`80d6b530`/`80d6bc70` (send/get), `804c83e0:3a2c8b78` (reply header) |
| free-slot allocator | `80cafdb0` (`waitForFreeSyncChannel`) |
| decompiled C | `dump/tmp_audit/out/ffffffff809eb760.c`, `…809ec620.c`, `…809efaf0.c`, `…809f0390.c`, `…80816b10.c`, `…80816bd0.c`, `…808164a0.c`, `…805a0ef0.c`, `…804a1d20.c`, `…8059fd40.c`, `…809cd020.c`, `…80cad260.c`, `…80d6aa90.c`, `…80d6b530.c`, `…80d6bc70.c` |
