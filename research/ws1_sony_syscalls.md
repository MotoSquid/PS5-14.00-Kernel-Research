# WS1 — Sony-specific syscall surfaces (`namedobj`, `osem`, `physhm`, `mdbg`)

**Target:** PS5 firmware 14.00 (`Neko.1400`), sandboxed WebContent (uid 1)
**Status:** research note, 2026-11-29
**Scope:** reachability, ABI, object lifetime, known bugs, and one-call probes
**Local-only:** nothing here was committed, published, or uploaded.

---

## 0. Bottom line

| Surface | Syscalls | 14.00 status | Exploit value |
|---|---|---|---|
| `namedobj` | `0x22D` create, `0x22E` delete | **create confirmed reachable**: returned handle `0x9f` (159) on 14.00 | Low as-is. The PS4 4.05 type-confusion consumer (`namedobj_create_ex` via `mdbg_service`) is unreachable/gated on PS5; only the user-controlled *type* survives. |
| `osem` | `0x225`–`0x22C` | **not yet probed on 14.00**; works on 14.10 with `(name, attr, init, max)` | Medium. Rich lifetime/refcount object and the victim object in the public **Bagagwa** chain. The chain's root cause (AIO `663` mode 0) is probably patched in 14.00. |
| `physhm` | `0x275` open, `0x276` unlink | **not yet probed on 14.00**; 14.10 open returns an fd, but the mapping has no pager | Low. The descriptor is real, the memory is not usable; reading the mapping kills the process. |
| `mdbg_service` | `0x259` (and `0x23D` `mdbg_call`) | present in the PS5 table; 14.10 is gated/lethal | Do **not** probe. The PS4 namedobj path (`cmd 1`) is `cmd 0x1B` on 14.10 and kills on every shape tried. |

**There is no `namedobj_ctl` syscall.** The PS4/PS5 table has only create (`557`) and delete (`558`); `0x22F` is `set_vm_container`, not a namedobj control. The ctl-like work was an internal function (`namedobj_create_ex`) reached only through `mdbg_service`.

---

## 1. What is actually confirmed on 14.00

### 1.1 Local hardware result

`payload.probe10.js` ran on a cold boot and the one-call chain completed:

```text
host.log:8031  WINNER idx=40|table=0x0000001001a1b3f0|wrapper=0x0000001001ad7720|tableOff=0x33f0|stringIdx=1517|dashIdx=1516
host.log:8049  POC_RESULT idx=1|tag=namedobj_create|rax=557|ret=0x000000000000009f
host.log:8051  VERDICT 170
```

| Item | Value | Interpretation |
|---|---|---|
| syscall | `rax=557` (`0x22D`) | `sys_namedobj_create` |
| arguments | `(name="galberik_namedobj", 0, 0)` | name pointer, opaque value, subtype |
| return | `0x9f` = **159** | positive handle; not `-1` |
| process | WebContent pid 170, uid 1, `is_in_sandbox=1` | sandbox does not block this syscall |

Sources: `document/en/ps5/src/poc/payload.probe10.js`, `host.log:8031–8051`.

**This is the only 14.00-specific positive in this report.** Everything else is either static analysis of an adjacent PS5 capture, a measurement on 14.10, or a historical PS4 result.

### 1.2 Documentation drift

`PHASE1_REPORT.md` §3.5 still says the Sony surfaces are “not yet probed”, and `PHASE2_PLAN.md` lists `payload.probe10.js` as the first action. The log shows that action has already run successfully. Treat `host.log:8049` as the current 14.00 fact and update the Phase 1 table when convenient.

Also note `document/en/ps5/index.html` currently points at `payload.probe10.js`; it must be restored to `payload.js` after the probe session per the Phase 2 rules.

---

## 2. Syscall table (confirmed numbers)

The PS4 and PS5 tables agree for this range. Sources: PS5 Developer wiki syscall table, `mast1c0re/sdk/include/ps/syscall/table.hpp`, `garlicsaves` syscall reference.

| Dec | Hex | Name | Notes |
|---:|---:|---|---|
| 549 | `0x225` | `sys_osem_create` | name, attributes, initial, maximum |
| 550 | `0x226` | `sys_osem_delete` | delete by handle |
| 551 | `0x227` | `sys_osem_open` | open by name, second handle |
| 552 | `0x228` | `sys_osem_close` | close one handle |
| 553 | `0x229` | `sys_osem_wait` | blocking wait, timeout pointer |
| 554 | `0x22A` | `sys_osem_trywait` | non-blocking poll |
| 555 | `0x22B` | `sys_osem_post` | post count |
| 556 | `0x22C` | `sys_osem_cancel` | cancel waiters |
| 557 | `0x22D` | `sys_namedobj_create` | **confirmed on 14.00** |
| 558 | `0x22E` | `sys_namedobj_delete` | handle + type |
| 559 | `0x22F` | `sys_set_vm_container` | **not** namedobj ctl |
| 560 | `0x230` | `sys_debug_init` | not namedobj ctl |
| 573 | `0x23D` | `sys_mdbg_call` | debugger call, credential-gated |
| 601 | `0x259` | `sys_mdbg_service` | debugger service, gated |
| 629 | `0x275` | `sys_physhm_open` | physical shared memory |
| 630 | `0x276` | `sys_physhm_unlink` | unlink |
| 663 | `0x297` | `sys_aio_multi_wait` | Bagagwa root cause (AIO, not WS1) |

**`namedobj_ctl` does not exist.** The only ctl-shaped entry point on PS4 was the internal `namedobj_create_ex(id_table *, char *name, ...)`, called from `mdbg_service` case 1. It was not a syscall and has no PS5 syscall number.

---

## 3. `namedobj` deep dive

### 3.1 Signature and argument layout

**PS4 4.05 source (fail0verflow):**

```c
struct namedobj_usr_t {
    char *name;       /* +0x00 */
    void *object;     /* +0x08 */
    u64   field_10;   /* +0x10 */
};

int sys_namedobj_create(struct thread *td, void *args) {
    kind = *((_DWORD *)args + 4) | 0x1000;   /* low 32 of args[2] */
    name = malloc(0x20, M_NAME, 2);
    copyinstr(args[0], name, 0x20, NULL);     /* max 31 chars + NUL */
    no = malloc(0x18, M_NAME, 2);
    no->name = name;
    no->object = args[1];
    handle = id_alloc(td->td_proc->sce_idt, &ide);
    id_set(ide, kind, no, name);
    td->td_retval[0] = handle;
}
```

**PS5 13.60 handler capture (decompiled):**

```c
struct sys_557_args {
    const char *user_name;   /* +0x00 */
    uint64_t opaque_value;   /* +0x08, stored unchanged */
    uint32_t subtype;        /* +0x10, only low 16 bits used */
    uint32_t pad_14;
};

struct named_record_557 {
    char *kernel_name;       /* +0x00, 0x20-byte copyinstr buffer */
    uint64_t opaque_value;   /* +0x08 */
    uint64_t unknown_10;     /* +0x10, allocated, not explicitly written */
};                           /* sizeof == 0x18 */

effective_type = (subtype & 0xffff) | 0x1000;
```

Source: `results/kernel_handlers/decompiled/sys_557.c` in `ZigZagBoi1/PS5-14.10-Research`.

**What the three arguments mean:**

| Arg | Type | Meaning | Validated? |
|---|---|---|---|
| 0 | `const char *` | NUL-terminated name, copied with a `0x20` bound | Yes: non-NULL, must terminate within 32 bytes. Names ≤31 chars accepted; 32+ → `-1` (14.10 probe 557d). |
| 1 | `uint64_t` | Opaque value stored in the record at `+0x08` | No observed validation. Not dereferenced. PS4 called it `object`. |
| 2 | `uint32_t` | Subtype/flags; only low 16 bits survive, then `\| 0x1000` | **No `0x4000` rejection in the 13.60 capture.** |

The third argument is **not** a size and **not** a pointer. `0x1000` is OR'd in by the kernel, so a user subtype of `0` yields type `0x1000`, and `0x4000` yields `0x5000` (`IDT_TYPE_NAMEDOBJ_DBG`).

The record's third qword (`+0x10`) is allocated but not explicitly initialised in the 13.60 body. No reachable syscall reads it, so it is not a leak by itself; it only matters if a future/other consumer casts the record to a larger type.

**Important 14.10 probe caveat:** probe `791a` claims to sweep “flags” but places the value in **arg 1** (`557(ptr, f, 0, ...)`), not arg 2. It therefore swept the opaque value, not the subtype. The 14.10 runs do **not** prove that `0x4000` is accepted as a subtype. That question is still open on 14.10 and 14.00, and is exactly what the next probe should answer.

### 3.2 Handle semantics and lifetime

| Property | Finding | Source |
|---|---|---|
| Handle type | Small integer from the process object table, not a file descriptor | PS4 `id_alloc`; 14.10 `process+0xc48` |
| Scope | **Per-process.** The table is `td->td_proc->sce_idt`; names/objects do not outlive the process | PS4 source; 14.10 `OBJECT_FAMILIES_14_10.md` |
| Encoding (14.10) | `generation << 13 \| slot`, 3-bit generation | 14.10 `OBJECT_TABLE_14_10.md` |
| Handle 159 | Most likely generation 0, slot 159. Encoding on 14.00 is unverified | local + 14.10 model |
| Name | Copied on create; the user pointer is not retained | 14.10 probe 557c; PS4 `copyinstr` |
| Name as key | **No.** Four creates with the same name returned four distinct handles on 14.10 | 14.10 probe 254a, `SYSCALL_557_14_10_RECLASSIFIED.md` |
| Duplicate names | Allowed; no lookup/`open` syscall exists | same |
| Delete | `558(handle, kind)`; frees name + record; returns `0` | 13.60 `sys_558_deep.c`; 14.10 probe 790a |
| Double delete | First `0`, then `-1` (stale handle refused) | 14.10 probe 790a |
| Cross-family delete | `558` on an evf handle → `-1`; `539`/`550` on a namedobj handle → `-1` | 14.10 `OBJECT_TABLE_14_10.md` |
| Handle-sweep side effect | After a brute-force `558` sweep, `557` creation failed 32/32 (probe 783a); treat handle sweeps as unsafe | 14.10 probe 783a |

### 3.3 `namedobj_delete` signature

```c
/* PS5 13.60 */
int sys_558(struct thread *td, uint32_t *args) {
    /* args[0] = handle (u32) */
    /* args[1] low 16 bits = kind, OR'd with 0x1000 */
    rec = id_wlock(idt, args[0], (args[1] & 0xffff) | 0x1000, &ide);
    if (!rec) return ESRCH;             /* 3 */
    id_free(idt, args[0], ide);
    id_unlock(ide);
    free(rec->name);
    free(rec);
    return 0;
}
```

**Practical rule:** the `kind` passed to `558` must match the type stored by `557`.

| Created with subtype | Stored type | `558(h, 0)` | `558(h, 0x4000)` |
|---:|---:|---:|---:|
| `0` | `0x1000` | `0` | `-1` |
| `0x4000` | `0x5000` | `-1` | `0` |

This differential is the cleanest way to prove that the subtype field is real and user-controlled on 14.00.

### 3.4 The PS4 4.05 type confusion (historical)

**Mechanism (fail0verflow + Cryptogenic):**

1. `namedobj_create(name, object, 0x4000)` stores a 24-byte `namedobj_usr_t` under type `0x5000` (`IDT_TYPE_NAMEDOBJ_DBG`).
2. `mdbg_service(cmd=1, struct)` calls the internal `namedobj_create_ex()`, which does `id_rlock_name(idt, 0x5000, name)` and casts the 24-byte record to a 40-byte `namedobj_dbg_t`.
3. It writes five fields at offsets `0x00`, `0x08`, `0x10`, `0x18`, `0x20`. The write at `0x00` overwrites the low 32 bits of `no->name`; the writes at `0x18`/`0x20` run past the 24-byte allocation.
4. `namedobj_delete(handle, 0x4000)` then `free()`s `no->name` (attacker-controlled low 32 bits, heap-prefix preserved) and the record → arbitrary free / UAF.

**Fix:** PS4 4.06 added a single guard in `sys_namedobj_create`:

```c
if (!(kind & 0x4000) && name) { ... }
```

No CVE was assigned. Sources: [fail0verflow, “The First PS4 Kernel Exploit: Adieu”](https://fail0verflow.com/blog/2017/ps4-namedobj-exploit/), [Cryptogenic write-up](https://github.com/Cryptogenic/Exploit-Writeups/blob/master/PS4/%22NamedObj%22%204.05%20Kernel%20Exploit%20Writeup.md), [Exploit-DB 44232](https://www.exploit-db.com/papers/44232).

### 3.5 Does the bug survive in PS5 14.00?

Two independent conditions are required. They have different answers.

#### Condition A — does `557` still accept subtype `0x4000`?

- The 13.60 handler capture has **no `kind & 0x4000` check**. It masks `subtype & 0xffff`, ORs `0x1000`, and passes the result to `id_set`. So the *shape* of the bug (user-controlled type `0x5000`) is present in that capture.
- 14.10 has not actually measured subtype `0x4000` (the `791a` probe put the value in the wrong argument).
- 14.00 is between 13.60 and 14.10. **Hypothesis: `0x4000` is accepted on 14.00.** This is cheap to confirm with one call.
- Even if accepted, this only creates a `0x5000`-typed 24-byte record. It is not by itself corruption.

#### Condition B — is there a reachable consumer that casts it?

- The PS4 consumer was `mdbg_service` case 1 → `namedobj_create_ex`.
- On PS5 the equivalent service is `sys_mdbg_service = 601` (`0x259`). On 14.10:
  - command `0x1B` is the name-keyed 0x48-byte struct path (the structural analogue of PS4 case 1);
  - it **kills the process on every argument shape tried** (probes `1355a`, `1195a`, `1541a`, `1542a`, `1543a`);
  - the other commands are gated or inert; no command copies a kernel pointer to userland.
- On 14.10, namedobj **names are not keys**: four creates with the same name produced four distinct objects, and no name-based lookup exists. Even a working `namedobj_create_ex` would have no way to find the object by name.
- The PS5 record layout (`name` at `+0`, `opaque` at `+8`, one uninitialized qword at `+0x10`) is the same 0x18 size, so the cast would still be an over-write if a consumer existed.

**Conclusion:** the *precondition* (user-controlled type) probably survives; the *consumer* does not. The full 4.05 chain is dead on PS5 14.00 as far as public evidence shows. Do not prioritize namedobj beyond a one-call confirmation of Condition A.

> Do not confuse “`0x4000` accepted” with “exploitable”. A positive create with `0x4000` is a finding about the type field, not a UAF.

---

## 4. `osem` deep dive

### 4.1 ABI

The PS4/PS5 numbers are `549`–`556` (`0x225`–`0x22C`). The ABI below is measured on 14.10; the 13.60 dossier had the name in the wrong slot, which is why early PS5 probes reported `-1`.

| Call | Number | Signature (measured 14.10) | Notes |
|---|---:|---|---|
| `osem_create` | `0x225` | `(const char *name, uint32_t attr, uint32_t initial, uint32_t max)` → handle | `max > 0`; `initial <= max`; `attr=0` and `0x101` accepted, `0x104` rejected |
| `osem_delete` | `0x226` | `(handle)` → `0`/`-1` | removes the name; open handles keep the object alive |
| `osem_open` | `0x227` | `(const char *name)` → handle | second handle to the same object; increments refcount |
| `osem_close` | `0x228` | `(handle)` → `0`/`-1` | decrements refcount; frees at zero; double close `0` then `-1` |
| `osem_wait` | `0x229` | `(handle, uint32_t count, struct timespec *timeout)` → `0`/`-1` | blocks; timeout pointer is read/written |
| `osem_trywait` | `0x22A` | `(handle, uint32_t count)` → `0`/`-1` | non-blocking; second poll after success → `-1` |
| `osem_post` | `0x22B` | `(handle, uint32_t count)` → `0`/`-1` | count above max → `-1` |
| `osem_cancel` | `0x22C` | `(handle, uint32_t count, uint32_t *result)` → `0`/`-1` | writes a result word |

Concrete 14.10 evidence:

```text
549(name,0,0,1)        = 520
549(name,0,1,2)        = 521
549(name,0,2,1)        = -1   (init > max)
549(name,0,0,0)        = -1   (max == 0)
549(NULL,0,0,1)        = -1
549(name,0x104,0,1)    = -1   (attribute rejected)

555(h,1) = 0    554(h,1) = 0    554(h,1) again = -1
555(h,3) = -1   554(h,2) = -1   555(h,0) = -1
556(h,0,&res) = 0   res = 0
```

Sources: 14.10 probes `349a`–`349d`, `824a`, `825a`, `841a`–`846a`; `ATTACK_SURFACE.md` §“osem's slot order is not the dossier's”.

### 4.2 Object and lifetime

From the 14.10 measurements and the public Bagagwa write-up (13.60 layout):

| Property | Value | Confidence |
|---|---|---|
| Object allocation | `malloc(0x60, M_osem)` (96 bytes, 128-byte zone) | 13.60 chain, high for 13.60; unverified 14.00 |
| Refcount | 32-bit at `obj+0x54` | 13.60 chain; unverified 14.00 |
| Registry | Name lookup shares the per-process object table; a registered name holds a reference | 14.10 probes 439a/443a/825a |
| Delete vs close | `delete` removes the name; `close` drops one handle ref; object freed when refcount hits 0 | 14.10 `OBJECT_TABLE_14_10.md` |
| Cross-process | Handles are per-process; names do not outlive the process | 14.10 `OBJECT_FAMILIES_14_10.md` |
| Generation | 3-bit generation in the handle high bits, wraps after 8 reuses | 14.10 probes 210a–213a |

**Known logic quirk (14.10):** after enough churn, a stale `osem` open handle can alias a newly allocated object in the same slot. Probe `831a` showed a stale `555(stale, 0x80)` then `555(B, 0x90)` returning `-1`, which the authors read as the stale handle writing B's counter. This is a stale-handle alias caused by the 3-bit generation wrap, not a type confusion. It stayed within the `osem` class and produced no crash.

### 4.3 Known exploitation use: the Bagagwa chain

This is the most important osem fact for 14.00.

Public “Bagagwa” multi-chain write-up (2026-09-06) uses **`osem` as the victim object** for a decrement primitive:

1. **Root cause:** `aio_multi_wait` (`663`, `0x297`) with `mode = 0` and `num >= 2` links the same waiter node onto several requests. Cleanup unlinks only the last owner, frees the waiter array, and leaves `req->waiters` dangling.
2. **Primitive:** when a request is later woken, the waker does `dec dword ptr [rax]` on an attacker-influenced pointer. This is a controlled 32-bit decrement.
3. **Victim:** an `osem` object is `malloc(0x60)` with a 32-bit refcount at `+0x54`. Decrementing it to zero, then calling `osem_delete`, frees the object while an `osem_open` handle still exists → UAF.
4. **Leak:** a second AIO debug syscall (reported as `727` in the write-up; the public 14.10 table labels `727` `posix_fadvise`, so treat the number as firmware-specific) leaks kernel pointers to make the reclaim reliable.

Sources: [Bagagwa write-up (Pastebin)](https://pastebin.com/hrRgDXLL), [BiteYourConsole summary](https://www.biteyourconsole.net/2026/09/11/ps5-bagagwa-scoperto-un-nuovo-exploit-kernel-nella-syscall-aio_multi_wait/), [PS5 Developer wiki Vulnerabilities](https://www.psdevwiki.com/ps5/Vulnerabilities).

**14.00 status:** the public chain is documented up to 13.60, and the PS5 wiki marks the AIO bug “patched: maybe since 14.00”. This is a **cross-workstream** issue, not an osem bug. If the AIO decrement is gone on 14.00, osem is still a well-shaped victim object but there is no primitive to drive its refcount to zero.

> Do not confuse Bagagwa (`aio_multi_wait 663`) with “Prolapse” (`aio_multi_delete`). Prolapse was confirmed by its author to be non-functional on 14.00/14.10. They are different AIO bugs.

### 4.4 Does osem survive on 14.00?

- The syscall numbers are present in the PS5 table and the family works on 14.10.
- The handler has **no credential check** in the 13.60 dossier; the sandbox is the only gate.
- **Hypothesis: `549(name, 0, 0, 1)` returns a positive handle on 14.00.** This is the second-most-valuable one-call probe after namedobj.
- The osem object's *layout* on 14.00 is unknown; do not assume `+0x54` without a dump.

---

## 5. `physhm` deep dive

### 5.1 ABI (14.10 / 13.60)

`sys_physhm_open = 629` (`0x275`), `sys_physhm_unlink = 630` (`0x276`). The 13.60 decompile recovers `narg=4`:

```c
struct args_629 {
    uint64_t path_or_one;  /* +0x00: 1 = anonymous sentinel, else a path pointer */
    uint32_t oflag;        /* +0x08: 2 = O_RDWR is the only accepted value */
    uint16_t mode;         /* +0x0c */
    uint32_t arg3;         /* +0x10: mode enum, not a length */
};
```

Behavior measured on 14.10:

| Call | Result |
|---|---|
| `629(1, 0, 0, 0)` | `-1` / EINVAL |
| `629(1, 2, any, 0..3)` | **descriptor** (fds 22, 26, 27 observed) |
| `629(1, arg1 != 2, ...)` | `-1` |
| `629(path, ...)` for `/`, `/dev`, `/dev/physhm0`, `/tmp`, `/app0` | `-1` |
| `open("/dev/physhm*")` | `-1` |
| `630` with path or sentinel | `-1` |

The descriptor is real: `fstat` shows a FreeBSD-11 `struct stat`, inode `0x0000000100009000`, `st_size = 0x4000`. But:

- `mmap(0, 0x4000, RW, MAP_SHARED, fd, 0)` **succeeds** and returns a valid-looking VA.
- The **first read** of that VA faults with `tf_err = 0x4` (`P=0`, user read) and **kills the process**. The vm_object has no pager and no swap backing, so no page can be materialised.
- `read`, `write`, `FIODTYPE`, `FIONBIO` all return `-1`; `628 mmap_dmem` refuses the fd.

Source: `docs/SHM_629_AND_COPYIN_14_10.md`, `results/kernel_handlers/decompiled/sys_629.c`, probes `313a`–`321a`.

### 5.2 Exploit value and 14.00 status

- `physhm_open` is an **inert descriptor**: the open is safe, the mapping is not.
- No public CVE or write-up shows a physhm bug.
- The sentinel branch bypasses the path/credential check and returns a descriptor, so it is reachable from a game process on 14.10; the path branch stops at a credential/prefix check.
- **Hypothesis: 14.00 behaves the same.** A positive `629(1, 2, 0, 0)` is a reachability finding, not a memory primitive. Do not touch the mapping on the only test console.

---

## 6. `mdbg_service` on 14.00

| Item | Value |
|---|---|
| Syscall | `601` (`0x259`) `sys_mdbg_service`; `573` (`0x23D`) `sys_mdbg_call` |
| PS4 4.05 role | case 1 copied a 0x48-byte struct (32-byte name at `+0x28`, force-NUL'd at byte 31) and called `namedobj_create_ex` |
| PS5 14.10 status | present; every useful command is gated by an attach/credential state |
| Namedobj path | command `0x1B` (structural analogue of PS4 case 1); **kills the process on all shapes tried** |
| Safe-looking commands | `0x00` returns `{0x100,0}`; `0x0E` returns `{0,0}`; `0x1A` returns `{0}`; none leak a pointer |
| Lethal / parking | `0x03`, `0x04` panic; `0x08`, `0x0C` park; `0x1B`, `0x27` kill |
| Conclusion | **Do not probe on the only console.** It is a debugger session manager, not a reachable object-table ctl. |

Sources: `docs/MDBG_601_COMMAND_MAP_14_10.md`, `docs/SYS601_SECOND_STAGE_14_10.md`, `results/kernel_handlers/decompiled/sys_601_deep.c`.

---

## 7. Vulnerability / CVE summary

| Surface | Public issue | CVE | Affected | Does it survive on 14.00? |
|---|---|---|---|---|
| `namedobj` | PS4 4.05 type confusion → arbitrary free/UAF | **none** | PS4 ≤ 4.05; fixed in 4.06 | Type field likely still user-controlled; the `mdbg` consumer is unreachable/lethal. **Not exploitable as-is.** |
| `osem` | Victim object in Bagagwa (AIO `663` mode 0 decrement → `osem` refcount → free with open handle) | **none** (Bagagwa heading says “no CVE”) | PS5 ≤ 13.60; patched “maybe 14.00” | osem family likely present; the AIO decrement is probably patched. **Needs a new primitive.** |
| `physhm` | None; 14.10 mapping is a stub with no pager | none | — | Likely the same stub. **No memory primitive.** |
| `mdbg` | None; gated debug service | none | — | Present, gated. **Not reachable.** |

The PS4 4.05 bug is a Sony-specific `idt` design flaw, not a FreeBSD bug. FreeBSD CVEs (e.g. CVE-2024-43102 in `umtx`) do not map onto `namedobj`/`osem`/`physhm`; they belong to WS2.

---

## 8. Sandbox reachability constraints (WebContent, uid 1)

| Constraint | Effect on WS1 |
|---|---|
| `0x22D` is allowed | Confirmed by the `0x9f` return. The sandbox filter does not block this number. |
| `0x225`/`0x275` untested | Likely allowed if the filter is family-agnostic; the handlers have no credential check (`osem`) or a sentinel bypass (`physhm`). Must be probed. |
| Name buffers | Must be in mapped user memory. `alloc_string()` in the stage arena works (probe 10). |
| Name length | ≤31 characters (32 bytes including the NUL terminator); 32+ → EINVAL. |
| Errno | The raw `lk_close+7` stub bypasses errno. A `-1` cannot distinguish `EPERM`, `EINVAL`, or `ENOSYS`. Only positive returns are trustworthy. |
| Raw arguments | The ROP chain passes up to 6 args in registers; `poc_run()` builds a fixed plan, so a returned handle cannot be fed into a later call in the same run. |
| Object lifetime | Kernel objects die with the WebContent process; a probe that creates and does not delete leaks two small allocations until process exit. That is acceptable for one run. |
| Risk budget | One exploit run per cold boot. A bad `mdbg` or `physhm` mapping call can kill WebContent or the console. |

---

## 9. Probe recommendations

### 9.1 The exact next one-call probe (P1)

**Question:** does 14.00's `namedobj_create` accept subtype `0x4000`?

```js
// payload.probe11.js — cold boot, one call after getpid
function poc_run() {
  const name = alloc_string('galberik_ws1_k40'); // 17 chars, NUL-terminated
  return [
    {
      rax: 0x22d,                                  // sys_namedobj_create
      address: native_context.targets.syscall_wrapper,
      args: [name, 0, 0x00004000],                 // name, opaque, subtype
      tag: 'namedobj_create_kind4000',
    },
  ];
}
```

| Field | Value |
|---|---|
| Syscall | `0x22D` (`557`) |
| Args | `[name_ptr, 0, 0x4000]` |
| Name | `"galberik_ws1_k40"` (≤31 chars) |
| Expected positive signal | `POC_RESULT ... ret=0x<positive>`; a handle such as `0x9f` or `0x20x` |
| Positive meaning | The handler accepted `0x4000`; the stored type is `0x5000` |
| Negative meaning | `-1`: the 4.06 `kind & 0x4000` guard (or another validation) is present, **or** the call was blocked. Errno is unavailable, so treat it as “blocked or rejected”, not proof of the guard. |
| Safety | Allocates one 0x18 record + one 0x20 name. No user pointer is retained. No panic expected. Do not add a guessed delete to the same run. |

This is deliberately **not** a create+delete pair: the harness cannot feed the returned handle into the next call, and deleting a guessed handle could hit an unrelated object.

### 9.2 Follow-up P2 — type discrimination on delete

Only after P1 returns a positive handle `H`:

```js
function poc_run() {
  const H = 0x9f; // replace with the handle observed in P1
  return [
    { rax: 0x22d, address: native_context.targets.syscall_wrapper,
      args: [alloc_string('galberik_ws1_k40'), 0, 0x4000], tag: 'create_k40' },
    { rax: 0x22e, address: native_context.targets.syscall_wrapper,
      args: [H, 0x4000], tag: 'delete_k40' },
  ];
}
```

| Call | Expected if type is `0x5000` | Expected if type is `0x1000` |
|---|---|---|
| `558(H, 0x4000)` | `0` | `-1` |
| `558(H, 0)` (separate run/control) | `-1` | `0` |

Handles look deterministic for a fixed chain on a cold boot (probe 10 returned `0x9f`), but that is one observation. If P1's handle repeats, the first call re-creates the same slot and the delete is safe. If it differs, `558(H, ...)` returns `-1` harmlessly. **Do not brute-force `558` over a handle range** — 14.10 probe 783a wedged subsequent `557` creation.

### 9.3 P3 — `osem_create` reachability

```js
function poc_run() {
  const name = alloc_string('galberik_ws1_osem');
  return [
    { rax: 0x225, address: native_context.targets.syscall_wrapper,
      args: [name, 0, 0, 1], tag: 'osem_create' },
  ];
}
```

| Field | Value |
|---|---|
| Syscall | `0x225` (`549`) |
| Args | `(name, attr=0, initial=0, max=1)` |
| Expected positive | A handle (e.g. `0x208`/`0x20x`); `POC_RESULT ret=0x...` |
| Negative | `-1`: blocked, wrong ABI, or the family is absent |
| Safety | Creates a 0x60 kernel object; no wait/post, so it cannot block. Leaks one object until process exit. |

If positive, the next osem probes are `555(h,1)` (post), `554(h,1)` (trywait), and `553(h,1,tmo)` (wait) in separate small runs. Do not call `553` with a zero/invalid timeout on the main thread; a blocking wait can wedge the loader.

### 9.4 P4 — `physhm_open` sentinel (open only)

```js
function poc_run() {
  return [
    { rax: 0x275, address: native_context.targets.syscall_wrapper,
      args: [1, 2, 0, 0], tag: 'physhm_open_sentinel' },
  ];
}
```

| Field | Value |
|---|---|
| Syscall | `0x275` (`629`) |
| Args | `(path_or_1=1, oflag=2, mode=0, arg3=0)` |
| Expected positive | A descriptor (e.g. 22/26/27) |
| Negative | `-1`: sentinel branch blocked or ABI changed |
| Safety | **Open only.** Do not `mmap` it or read the mapping. On 14.10 the first read of the mapping is fatal to the process; `fstat` is safe but unnecessary. |

`physhm_unlink` (`0x276`) can be tried with `(1, 0, 0, 0)` in a separate run; 14.10 returned `-1` for every shape.

### 9.5 Note on the concurrent in-tree probes (`probe11` / `probe12`)

While this report was being written, two additional probe files appeared in the working tree and `index.html` was pointed at the second one (observed 2026-11-29 13:50). Both use an argument shape that does **not** match the ABI above, so a `-1` from them must not be read as a sandbox denial.

| File | Current args | Problem | Correct first-call shape |
|---|---|---|---|
| `payload.probe11.js` (`osem_create`) | `[name, 0, 0]` | Only 3 args; `max` (arg 4) is missing, so the kernel reads `r8` (likely 0) and `max=0` is rejected on 14.10 | `[name, 0, 0, 1]` |
| `payload.probe12.js` (`physhm_open`) | `[name, 0, 0]` | Path branch, `oflag=0`; 14.10 accepts only the sentinel `arg0=1` with `oflag=2` | `[1, 2, 0, 0]` |

This is a probe-shape issue, not a kernel result. Do not change the files from this research task; whoever owns the probe tree should correct them before drawing conclusions.

### 9.6 Avoid — `mdbg_service`

Do **not** run `601` on the only test console. On 14.10, `0x1B` kills on every shape and `0x03`/`0x04` panic. No namedobj ctl is reachable through it.

---

## 10. Confirmed vs hypothesis

| Claim | Status | Evidence |
|---|---|---|
| `namedobj_create` is callable from sandboxed WebContent on 14.00 | **Confirmed** | `host.log:8049`, `ret=0x9f` |
| `0x9f` is a positive handle, not an fd | **Confirmed positive; fd-vs-handle is a hypothesis** | PS4 `id_alloc` returns an object-table handle; 14.10 uses the same table |
| Handle 159 is process-scoped | **Confirmed by design; exact 14.00 encoding unverified** | `td->td_proc->sce_idt`; 14.10 `process+0xc48` |
| `namedobj` has no ctl syscall | **Confirmed** | PS4/PS5 syscall tables; `0x22F` = `set_vm_container` |
| PS4 4.05 type confusion was fixed in 4.06 | **Confirmed** | fail0verflow; no CVE |
| 14.00 accepts subtype `0x4000` | **Hypothesis** | 13.60 handler has no `0x4000` check; 14.10 measured the wrong argument |
| The `mdbg` consumer is unreachable on 14.00 | **Hypothesis (strong)** | 14.10 cmd `0x1B` lethal; names are not keys; no lookup |
| `osem_create` works on 14.00 | **Hypothesis** | Works on 14.10 with corrected ABI; no 14.00 probe yet |
| `osem` is the Bagagwa victim | **Confirmed for the public chain** | Pastebin write-up; psdevwiki |
| Bagagwa's AIO trigger is patched on 14.00 | **Hypothesis (wiki: “maybe”)** | psdevwiki; public chain documented to 13.60 |
| `physhm_open(1,2,0,0)` returns an fd on 14.00 | **Hypothesis** | 14.10 measurement |
| `physhm` mapping is unusable | **Confirmed on 14.10; likely on 14.00** | `tf_err=0x4`, process kill; `SHM_629_AND_COPYIN_14_10.md` |
| `mdbg_service` is present but gated | **Confirmed on 14.10** | `MDBG_601_COMMAND_MAP_14_10.md` |

---

## 11. Sources

### Local

| Path | Use |
|---|---|
| `PHASE1_REPORT.md` | Phase 1 sandbox map |
| `PHASE2_PLAN.md` | WS1 scope and first action |
| `SANDBOX_MAP.md` | Probe batches and raw returns |
| `KERNEL_ROADMAP.md` | Phase 2 shortlist |
| `host.log:8031–8051` | 14.00 `namedobj_create` → `0x9f` |
| `document/en/ps5/src/poc/payload.probe10.js` | Exact probe that ran |
| `document/en/ps5/src/core.js` | `SYSCALL` table and harness constants |

### Public / adjacent firmware

| URL | Use |
|---|---|
| https://fail0verflow.com/blog/2017/ps4-namedobj-exploit/ | PS4 `idt` layout, `namedobj_create/delete`, `mdbg_service` case 1, 4.06 fix |
| https://github.com/Cryptogenic/Exploit-Writeups/blob/master/PS4/%22NamedObj%22%204.05%20Kernel%20Exploit%20Writeup.md | 0x5000/0x4000 values, arbitrary-free mechanics |
| https://www.exploit-db.com/papers/44232 | Same, CVE “N/A” |
| https://www.psdevwiki.com/ps5/Syscalls | PS5 syscall numbers |
| https://github.com/McCaulay/mast1c0re/blob/master/sdk/include/ps/syscall/table.hpp | PS4/PS5 syscall table |
| https://garlicsaves.com/tools/syscalls?platform=ps5 | Cross-check of numbers |
| https://github.com/ZigZagBoi1/PS5-14.10-Research | 14.10 measurements and 13.60 handler dossiers |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/docs/SYSCALL_557_14_10_RECLASSIFIED.md | 557 args, name, handle table |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/docs/OBJECT_TABLE_14_10.md | Handle encoding, lifetime, cross-family checks |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/docs/OBJECT_FAMILIES_14_10.md | Namedobj/osem lifetime, registry scoping |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/docs/MDBG_601_COMMAND_MAP_14_10.md | `mdbg_service` command map, `0x1B` lethal |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/docs/SHM_629_AND_COPYIN_14_10.md | `physhm_open` ABI, unusable mapping |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/results/kernel_handlers/decompiled/sys_557.c | 13.60 `namedobj_create` body |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/results/kernel_handlers/decompiled/sys_558_deep.c | 13.60 `namedobj_delete` body |
| https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/results/kernel_handlers/decompiled/sys_629.c | 13.60 `physhm_open` body |
| https://pastebin.com/hrRgDXLL | Bagagwa chain: AIO 663 + osem refcount |
| https://www.biteyourconsole.net/2026/09/11/ps5-bagagwa-scoperto-un-nuovo-exploit-kernel-nella-syscall-aio_multi_wait/ | Bagagwa summary |
| https://www.psdevwiki.com/ps5/Vulnerabilities | Bagagwa “patched maybe 14.00” |
| https://pbxscience.com/ps5-prolapse-kernel-exploit-confirmed-unusable-on-firmware-14-00-and-14-10/ | Prolapse is a different AIO bug; not 14.00 |

---

## 12. Recommended order

0. **Fix the queued probe shapes first.** The in-tree `payload.probe11.js` / `payload.probe12.js` will otherwise return false negatives (see §9.5).
1. **P1** (`0x22D`, subtype `0x4000`) on the next cold boot. One call. This answers the only open namedobj question that matters.
2. **P3** (`0x225`, osem create) on the following cold boot. A positive handle opens the richer WS1 surface.
3. **P2** only if P1 is positive; use the observed handle, not a guessed one.
4. **P4** (`0x275`, physhm open) only if the team wants the reachability row; do not touch the mapping.
5. **Do not** run `mdbg_service` on the only console.

If P1 is negative, the namedobj branch stops being a lead: the 4.06 guard is present, the subtype is rejected, or the call was blocked — errno cannot separate them, and there is no other consumer. If P3 is also negative with the corrected 4-argument shape, WS1 is effectively a dead workstream on 14.00 and effort should move to WS2 (`umtx`) / WS3 (network) or the AIO question in the Bagagwa chain.
