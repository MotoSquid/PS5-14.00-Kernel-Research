# AIO debug syscalls 726/727 and the post-Prolapse sibling sweep — PS5 14.00

**Status:** read-only static audit, 2026-12-06. No hardware, no console, no
commits. Only this file was written.
**Image:** `dump/kernel_1400/kernel_1400.elf` (`J03984597`, Sep 9 2026).
Text base `0xffffffff80210000`; `VA→file = VA − 0xffffffff80200000`.
Every address below was disassembled directly with Capstone 5 and cross-checked
against `research/subagent_aio_sony.md` (object model, lock scheme).
**Question:** after the 14.20 token fix landed in `aio_multi_delete`, do the
sibling AIO paths or the two AIO debug syscalls (726/727) carry the same
drop-lock/re-lookup identity gap, or leak kernel memory?

---

## 0. Verdict

**Negative. No new primitive, and the 14.23 "727 is a kernel info leak" claim
does not hold on 14.00.**

1. **726 `get_aio_debug_submit_info` and 727 `get_aio_debug_request_info` are
   fully serialised.** Both resolve the target process, take the AIO id-table
   entry via `id_lookup_index` (which holds the entry's `sx` shared), walk the
   object while that shared lock is held, and release every entry they take
   (`id_release`). A concurrent `aio_multi_delete` blocks on the exclusive
   `sx_xlock`, so there is no read-after-free on the debug path.
2. **Neither copies kernel pointers.** 727 copies three fields per request
   record — `{fd, nbytes, offset}` — out of the **caller's own descriptor copy**
   (`AIO_obj+0x20 + (sub+idx)*0x28`). 726 copies a 16-byte summary of the AIO
   object/queue entry: `{handle, dword [qe+0x38], dword [obj+4], dword [qe]}`.
   These are the request's own values/status, not `qe`/`reqhdr`/engine kernel
   addresses.
3. **The lengths are caller-bounded, not caller-sized into the kernel.** Both
   check `count <= aiotab[+0x228]` (max slots) before `malloc`, cap the walk at
   the table size, and then `copyout` only the number of records actually
   produced (`actual <= count`). A short user buffer produces a userland
   `EFAULT`; it cannot make the kernel write past the kernel allocation.
4. **The only drop-lock/re-lookup identity gap is still `aio_multi_delete`.**
   Wait/poll/cancel take the shared `id_lookup` and never free; submit takes the
   exclusive lock for install/error cleanup. The 14.20 token compare was applied
   to delete only, because delete is the only free path. This confirms the
   sibling concern in the 14.23 scene notes is a false lead on 14.00.

**Action:** do not spend a boot on 726/727; do not re-open the AIO sibling
identity lane. The AIO family's live question is still the 3-bit generation ABA
(8 wraps inside the `sx` drop), which `subagent_aio_sony.md` §4.1 already
characterises as race-gated and not statically demonstrable.

---

## 1. 727 `get_aio_debug_request_info` — `0xffffffff805bb980` (narg 5)

### 1.1 Arguments and gate

```
805bb9a0  r14d = [rsi+0x00]        ; pid
805bb9a3  ecx  = [rsi+0x08]        ; handle (slot | sub<<16)
805bb9a6  r15  = [rsi+0x10]        ; user output buffer
805bb9aa  eax  = [rsi+0x18]        ; count
805bb9ad  r12  = [rsi+0x20]        ; user out-count pointer
805bb9b8  test r15,r15 / test r12,r12 -> EINVAL(0x0e) if NULL
805bb9d5  call 0xffffffff80744ac0   ; pget(pid, 0x15, &proc)
805bba3d  call 0xffffffff807b0a10   ; target-process permission/visibility gate
805bba4b  rbx = [proc+0xc48]        ; per-process AIO id table
805bba5f  cmp eax, [rbx+0x228]      ; count <= max slots, else EINVAL(0x16)
805bbb63  call 0xffffffff80e314c0   ; malloc(count*0x18, M_WAITOK)
```

`0x80744ac0` is the pid-hash `pget` (locks the global proc hash, compares
`[proc+0xbc]` to the pid); `0x807b0a10` is the follow-up visibility/debug gate.
The syscall is therefore not an unconditional cross-process read; it is the
normal `pget` + can-see pair.

### 1.2 Walk and copy

```
805bbbc1  call 0xffffffff805a2830   ; id_lookup_index(table, slot, 0x160, &entry)
805bbb98  call 0xffffffff805a25f0   ; id_release(entry)   [per slot]
805bbc50  call 0xffffffff805a25f0   ; id_release(entry)   [match path]
805bbc78  call 0xffffffff805a25f0   ; id_release(entry)   [end path]
```

`id_lookup_index` takes the entry's `sx` shared before returning; the three
`id_release` call sites cover every exit. The object walk is:

```
rcx = [state+0x28 + idx*8]          ; queue_ent[idx]
rsi = [rcx+0x20]                    ; reqhdr
n   = [rsi]                         ; number of descriptors
rsi = [state+0x20]                  ; descriptor copy (user request array)
base = (handle>>16) + sub
record[0]  = dword [desc + base*0x28 + 0x20]   ; fd
record[1]  = qword [desc + base*0x28 + 0x08]   ; nbytes
record[2]  = qword [desc + base*0x28 + 0x00]   ; offset
```

This is the **user-submitted `SceAioRWRequest` copy**, not a kernel pointer.
`copyout(records, r12, actual*0x18)` writes at most `count*0x18`; `actual <=
[state]`. No kernel OOB, no pointer disclosure.

**Confidence:** argument layout, gate calls, lock/release sites and record
fields are **[P]** (instruction-level). "Not a kernel-pointer leak" is **[P]**
for this 14.00 build; the 14.23 note's claim is either a different build or a
misreading of the echoed request fields.

---

## 2. 726 `get_aio_debug_submit_info` — `0xffffffff805bb640` (narg 4)

```
805bb660  r15d = [rsi+0x00]        ; pid
805bb663  r14  = [rsi+0x08]        ; user output buffer
805bb667  r12d = [rsi+0x10]        ; count
805bb66b  rax  = [rsi+0x18]        ; user out-count pointer
805bb676  test r14,r14 / test rax,rax -> EINVAL(0x0e) if NULL
805bb690  call 0xffffffff80744ac0   ; pget(pid, 0x15, &proc)
805bb6f8  call 0xffffffff807b0a10   ; visibility/debug gate
805bb702  rax = [proc+0xc48]        ; id table
805bb717  cmp r12d, [rax+0x228]     ; count <= max slots
805bb7dc  call 0xffffffff80e314c0   ; malloc(count*0x10, M_WAITOK)
805bb84e  call 0xffffffff805a2830   ; id_lookup_index(...)
805bb824  call 0xffffffff805a25f0   ; id_release(...)
```

The record is `{handle|slot<<16, dword [qe+0x38], dword [obj+4], dword [qe]}` —
a status summary, not a pointer. The final `copyout` is `actual*0x10` with
`actual <= count`.

Same conclusion: serialised, bounded, no kernel pointer.

---

## 3. Sibling lock graph (verified call targets)

`call` targets resolved in the 14.00 text; `id_lookup_shared` =
`0xffffffff805a2620`, `id_lookup_exclusive` = `0xffffffff805a29e0`,
`id_release` = `0xffffffff805a25f0`, `free_queue_entry` =
`0xffffffff805bc7c0`, `id_free` = `0xffffffff805a2570`,
`id_lookup_index` = `0xffffffff805a2830`.

| handler | address | shared lookup | exclusive | free/queue-free | verdict |
|---|---|---:|---:|---:|---|
| `aio_multi_wait` 663 | `0xffffffff805b8ac0` | `0x805b8f54` | — | — | holds shared across `msleep`; no free |
| `aio_multi_poll` 664 | `0xffffffff805b98d0` | `0x805b9c65` | — | — | shared; release `0x805b9c4d` |
| `aio_multi_cancel` 666 | `0xffffffff805b9f60` | `0x805ba266` | — | — | shared; release `0x805ba24b` |
| `aio_multi_delete` 662 | `0xffffffff805b81f0` | `0x805b851f` | `0x805b8760` | `0x805b8872/88d6/88fb`, `id_free 0x805b89c7` | **the only identity gap** |
| `aio_submit_cmd` 669 | `0xffffffff805ba950` | — | `0x805bafc1` | `id_free 0x805bafd3` | install/error cleanup; no shared re-lookup |
| `get_aio_debug_request_info` 727 | `0xffffffff805bb980` | `id_lookup_index 0x805bbbc1` | — | — | shared; three releases |
| `get_aio_debug_submit_info` 726 | `0xffffffff805bb640` | `id_lookup_index 0x805bb84e` | — | — | shared; release `0x805bb824` |

This is the same conclusion as `subagent_aio_sony.md` §3, now with the debug
syscalls included: the free path is unique, so the identity check only matters
there. The 14.20 token compare (`0x805b8bfc` capture / `0x805b8c26` compare)
is correctly scoped to delete.

---

## 4. Why this is a useful negative

- It removes two syscalls (726/727) and five siblings from the "unprobed
  surface" list. `research/unaudited_surface.md` §3 lists 726/727 as
  "worth auditing for a different lifetime bug, and the debug info calls are
  copyout"; that audit is now done and negative.
- It corrects a piece of scene lore before it costs a boot: the 14.23 note's
  "727 = documented kernel info leak" is not true on the 14.00 implementation.
- It sharpens the AIO lane: the only remaining question is the 3-bit generation
  ABA in delete, which is **race-gated, not a missing check**. The next AIO
  work, if any, must be a race-window design (many threads / `sx` barging), not
  another static handler sweep.

## 5. Next surfaces (unchanged priorities)

1. Credential/saved-uid oracle (probe551, staged): the one route that can
   bypass the kernel bug entirely if the process kept `suid == 0` or the
   per-number filter missed `seteuid`/`setresuid`.
2. The `race22` graph: `select`/`poll`/`sendmsg`/`getsockopt` user-pointer
   lifetime after an unlock. That is a new-bug hunt, not a retry.
3. Only if (2) yields a candidate: a different kernel-entry surface.

Do not re-run 726/727, the AIO sibling sweep, the Prolapse same-id delete, or
the EVFILT reclaim.
