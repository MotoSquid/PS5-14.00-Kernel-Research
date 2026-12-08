# WS2 — `_umtx_op` attack surface (PS5 14.00)

**Status:** research complete — 2026-11-29  
**Target:** PlayStation 5, firmware 14.00 (`Neko.1400`), sandboxed WebContent process  
**Scope:** `_umtx_op` op table, CVE-2024-43102 / FreeBSD-SA-24:14.umtx, other `umtx` bugs, obtaining the full wrapper/errno under XOM, and positive-signal probes.  
**Inputs:** `PHASE1_REPORT.md`, `PHASE2_PLAN.md`, `SANDBOX_MAP.md`, `KERNEL_ROADMAP.md`.

**Rules followed:** local-only; no code changes, commits, publishes, or uploads. Confirmed facts and hypotheses are labelled separately. Sources are numbered in §8.

---

## 0. Bottom line

1. **The op numbering is FreeBSD 11-shaped.** `_umtx_op` is syscall 454 (`0x1c6`); op **16 = `UMTX_OP_WAKE_PRIVATE`**, op **25 = `UMTX_OP_SHM`**, op **26 = `UMTX_OP_ROBUST_LISTS`**. These constants are correct for a FreeBSD 11/12-era table and are not the source of the failures. **[S3][S4][S6]**
2. **CVE-2024-43102 is the only known memory-corruption bug in `umtx`, and it is dead on 14.00.** The SHM refcount UAF was introduced in FreeBSD 11.0 and exploited on PS5 firmware up to **7.61**. PS5 scene sources report it patched in **8.00**; 14.00 shipped 2026-09-16, years later. **[S8][S11][S14][S15][S16][S17][S28]**
3. **The PS5 14.x SHM handler looks stubbed, not merely patched.** A 14.10 community probe reports op 25 returning 0 for any valid address, −1 for an invalid address, ignoring the sub-op, with no fd and no VM work. Our 14.00 log is ambiguous: one run tagged `umtx_shm_creat` returned 0, later runs returned −1, and neither the op nor the key address was logged. This must be settled by one cheap probe, not assumed. **[S19][S20][S21][S32]**
4. **One residual lead exists, but it is unproven.** A 2026 fix (`75be7006`) stops an exiting thread from becoming a PI-mutex owner; the same code was introduced in 2016 and is present in 11.0. The public commit describes an assertion panic, but with `INVARIANTS` off the stale `uq_pi_contested` list may be a UAF. Everything else in the post-11.0 log is DoS/deadlock. **[S25]**
5. **WS2 should be deprioritized after one cold-boot SHM reachability probe.** The critical path is WS5 (libkernel/kernel dump or a working NID resolver), then WS1/WS3. The real WS2 unlock is not a new op — it is **errno/wrapper resolution**, because almost every `umtx` success returns 0. **[S22][S23][S33]**

---

## 1. Evidence ledger

| # | Claim | Status | Evidence |
|---|---|---|---|
| 1 | `_umtx_op` is syscall 454 (`0x1c6`) on PS5 14.00 | **Confirmed (local)** | `document/en/ps5/src/core.js` `umtx_op: 0x1c6`; all probes log `rax=454` **[S31]** |
| 2 | Syscall 454 is reachable from WebContent | **Confirmed (local + operator)** | `WAKE`-tagged probe returned 0; task brief; `PHASE1_REPORT.md` §3.5 **[S29][S32]** |
| 3 | Op **16** is the op that returned 0 | **Reported, not reproduced from saved artifacts** | `payload.probe4.js` passes **13**, not 16; `payload.probe5.js` passes 16 but labels it SHM. Logs do not record the `op` argument. **[S31][S32]** |
| 4 | Op 16 = `UMTX_OP_WAKE_PRIVATE` in FreeBSD 9/11/12/13 | **Confirmed (upstream source)** | `sys/sys/umtx.h` in stable/9, stable/11, stable/12, stable/13 **[S1][S3][S4][S5]** |
| 5 | Op 25 = `UMTX_OP_SHM`, op 26 = `UMTX_OP_ROBUST_LISTS` | **Confirmed (upstream source, 11+)** | stable/11 and stable/12/13 headers; FreeBSD 9/10 have `UMTX_OP_MAX 23` **[S1][S2][S3][S4][S5]** |
| 6 | SHM was introduced in FreeBSD 11.0 | **Confirmed (source + writeup)** | 10.3 header lacks SHM; 11.0 `kern_umtx.c` contains `umtx_shm`; accessvector says “since 11.0-RELEASE” **[S2][S6][S11]** |
| 7 | CVE-2024-43102 is a refcount UAF in `umtx_shm_unref_reg_locked` | **Confirmed (advisory + fix commit + audit)** | **[S8][S9][S10][S12][S13]** |
| 8 | It affects FreeBSD 11.0 through 14.1 | **Confirmed (writeup + code)** | **[S11]**; fixed in 13.3-p6, 13.4, 14.0-p10, 14.1-p4 **[S8]** |
| 9 | PS5 was vulnerable through FW 7.61 and patched in 8.00 | **Confirmed by multiple PS5 scene sources; not binary-verified here** | PS5Dev README (“impacts 1.00–7.61”); psdevwiki (“Patched: Yes since PS5 FW 8.00”); wololo/PSXHAX quoting flatz **[S15][S16][S17][S18]** |
| 10 | PS5 14.00 is therefore not vulnerable to CVE-2024-43102 | **Strong inference** | 14.00 released 2026-09-16, after 8.00; no contrary evidence **[S28]** |
| 11 | PS5 14.10 op 25 is a non-functional stub | **Community claim, not independently verified** | 14.10 repo probes 151a–152k; result files show create=0 for valid address, −1 for 0/0xDEAD, sub-op ignored, no fd/VM delta **[S19][S20][S21]** |
| 12 | Local op 25 create returned 0 once and −1 later | **Confirmed log fact; meaning unresolved** | `host.log:6919` (0), `host.log:6965,7007,7066,7305…7535` (−1); no op/key logging **[S32]** |
| 13 | Raw `lk_close+7` bypasses libkernel errno | **Confirmed (local control)** | `open("/nonexistent")` → −1, `POC_ERRNO value=0` (`host.log:7107,7110`) **[S29][S30][S32]** |
| 14 | `_umtx_op` is exported by libkernel under NID `04AjkP0jO9U` | **Confirmed by SDK NID database** | `aerolib.csv`; `ps5-payload-dev/sdk` `sce_stubs/libkernel.c` **[S22][S23]** |
| 15 | `__error` is NID `9BcDykPmo1I` | **Confirmed by NID DB + elfldr docs** | `aerolib.csv`; elfldr `pt_errno()` uses this NID **[S22]** |
| 16 | Other FreeBSD 11-era `umtx` bugs give kernel R/W | **Not proven**; one unproven PI-mutex/exiting-thread lead (§4.5) | commit log otherwise shows DoS/deadlock/assertion fixes **[S25]** |

---

## 2. The `_umtx_op` ABI and op table

### 2.1 Prototype and registers

```c
int _umtx_op(void *obj, int op, u_long val, void *uaddr1, void *uaddr2);
```

| Argument | Userland (SysV) | Kernel (`syscall`) |
|---|---|---|
| syscall number | `rax` = 454 (`0x1c6`) | `rax` |
| `obj` | `rdi` | `rdi` |
| `op` | `rsi` | `rsi` |
| `val` | `rdx` | `rdx` |
| `uaddr1` | **`rcx`** | **`r10`** |
| `uaddr2` | `r8` | `r8` |

The local chain loads `rcx`, then jumps to `lk_close + 7`, whose first instruction is the `mov r10, rcx` of the close syscall stub. That is why `args: [0, 25, 1, key, 0]` puts the SHM key in `uaddr1` and is structurally correct. **[S6][S31][S33]**

> **Important ABI detail:** `UMTX_OP_SHM` reads the address from **`uaddr1`**, not `obj`:
> `__umtx_op_shm(...) { return (umtx_shm(td, uap->uaddr1, uap->val)); }`
> `obj` is ignored for SHM. The flags word is `val`. **[S6][S7]**

### 2.2 Op table by branch

`UMTX_OP_MAX` / table length matters: FreeBSD 9/10 reject op ≥ 23; FreeBSD 11/12 accept 0–26; FreeBSD 13 adds 27–28.

The PS5 kernel base is recorded as FreeBSD 11.0 (`__FreeBSD_version 1100122`), and the PS5 syscall numbers seen so far match FreeBSD 11 amd64 (`getpid = 20`, `open = 5`, `mmap = 0x1dd`, `_umtx_op = 454`). Later firmware can carry selected merges, but the `umtx` op table shape is 11-era. **[S14][S31]**

| Op | 9.x | 10.x | 11.x | 12.x | 13.x | Name / notes |
|---:|---|---|---|---|---|---|
| 0 | `LOCK` | `LOCK` | `RESERVED0` | `RESERVED0` | `LOCK` (COMPAT10) | 9/10 legacy lock; 11/12 unimpl; 13 compat |
| 1 | `UNLOCK` | `UNLOCK` | `RESERVED1` | `RESERVED1` | `UNLOCK` (COMPAT10) | same |
| 2 | `WAIT` | `WAIT` | `WAIT` | `WAIT` | `WAIT` | shared futex wait |
| 3 | `WAKE` | `WAKE` | `WAKE` | `WAKE` | `WAKE` | shared futex wake |
| 4 | `MUTEX_TRYLOCK` | `MUTEX_TRYLOCK` | `MUTEX_TRYLOCK` | `MUTEX_TRYLOCK` | `MUTEX_TRYLOCK` | `umutex` |
| 5 | `MUTEX_LOCK` | `MUTEX_LOCK` | `MUTEX_LOCK` | `MUTEX_LOCK` | `MUTEX_LOCK` | `umutex` |
| 6 | `MUTEX_UNLOCK` | `MUTEX_UNLOCK` | `MUTEX_UNLOCK` | `MUTEX_UNLOCK` | `MUTEX_UNLOCK` | `umutex` |
| 7 | `SET_CEILING` | `SET_CEILING` | `SET_CEILING` | `SET_CEILING` | `SET_CEILING` | PP mutex ceiling |
| 8 | `CV_WAIT` | `CV_WAIT` | `CV_WAIT` | `CV_WAIT` | `CV_WAIT` | condition variable |
| 9 | `CV_SIGNAL` | `CV_SIGNAL` | `CV_SIGNAL` | `CV_SIGNAL` | `CV_SIGNAL` | condition variable |
| 10 | `CV_BROADCAST` | `CV_BROADCAST` | `CV_BROADCAST` | `CV_BROADCAST` | `CV_BROADCAST` | condition variable |
| 11 | `WAIT_UINT` | `WAIT_UINT` | `WAIT_UINT` | `WAIT_UINT` | `WAIT_UINT` | 32-bit wait |
| 12 | `RW_RDLOCK` | `RW_RDLOCK` | `RW_RDLOCK` | `RW_RDLOCK` | `RW_RDLOCK` | `urwlock` |
| 13 | `RW_WRLOCK` | `RW_WRLOCK` | `RW_WRLOCK` | `RW_WRLOCK` | `RW_WRLOCK` | `urwlock` |
| 14 | `RW_UNLOCK` | `RW_UNLOCK` | `RW_UNLOCK` | `RW_UNLOCK` | `RW_UNLOCK` | `urwlock` |
| 15 | `WAIT_UINT_PRIVATE` | `WAIT_UINT_PRIVATE` | `WAIT_UINT_PRIVATE` | `WAIT_UINT_PRIVATE` | `WAIT_UINT_PRIVATE` | private key |
| 16 | `WAKE_PRIVATE` | `WAKE_PRIVATE` | `WAKE_PRIVATE` | `WAKE_PRIVATE` | `WAKE_PRIVATE` | **confirmed constant** |
| 17 | `MUTEX_WAIT` | `MUTEX_WAIT` | `MUTEX_WAIT` | `MUTEX_WAIT` | `MUTEX_WAIT` | legacy |
| 18 | `MUTEX_WAKE` | `MUTEX_WAKE` | `MUTEX_WAKE` | `MUTEX_WAKE` | `MUTEX_WAKE` | deprecated |
| 19 | `SEM_WAIT` | `SEM_WAIT` | `SEM_WAIT` | `SEM_WAIT` | `SEM_WAIT` | deprecated |
| 20 | `SEM_WAKE` | `SEM_WAKE` | `SEM_WAKE` | `SEM_WAKE` | `SEM_WAKE` | deprecated |
| 21 | `NWAKE_PRIVATE` | `NWAKE_PRIVATE` | `NWAKE_PRIVATE` | `NWAKE_PRIVATE` | `NWAKE_PRIVATE` | array of addresses |
| 22 | `MUTEX_WAKE2` | `MUTEX_WAKE2` | `MUTEX_WAKE2` | `MUTEX_WAKE2` | `MUTEX_WAKE2` | bitset wake |
| 23 | — (`MAX`) | — (`MAX`) | `SEM2_WAIT` | `SEM2_WAIT` | `SEM2_WAIT` | `_usem2` |
| 24 | — | — | `SEM2_WAKE` | `SEM2_WAKE` | `SEM2_WAKE` | `_usem2` |
| 25 | — | — | **`SHM`** | **`SHM`** | **`SHM`** | create/lookup/destroy/alive |
| 26 | — | — | `ROBUST_LISTS` | `ROBUST_LISTS` | `ROBUST_LISTS` | register robust list |
| 27 | — | — | — | — | `GET_MIN_TIMEOUT` | 13+ |
| 28 | — | — | — | — | `SET_MIN_TIMEOUT` | 13+ |

**PS5 evidence for the table shape:** a 13.60 kernel decode cited by the 14.10 repo records `454,_umtx_op` and a handler jump table bounded at `0x1b` (27 entries); the same repo reports op 0 → `EOPNOTSUPP` and op > 26 → `EINVAL`, exactly FreeBSD 11 behavior. Treat this as community evidence, but it agrees with the FreeBSD 11 source. **[S19]**

### 2.3 Op families requested

**PI mutex / priority mutex**
- `4 TRYLOCK`, `5 LOCK`, `6 UNLOCK`, `7 SET_CEILING`.
- Flags live in `umutex.m_flags`: `UMUTEX_PRIO_INHERIT = 0x0004`, `UMUTEX_PRIO_PROTECT = 0x0008`.
- Legacy `17 MUTEX_WAIT`, `18 MUTEX_WAKE`, `22 MUTEX_WAKE2` are still in the table.
- `do_lock_umutex()` reads `m_flags`, then dispatches to `do_lock_normal`, `do_lock_pi`, or `do_lock_pp`. **[S6]**

**Robust lists**
- Op `26`; `val` = byte count (max 24), `uaddr1` = `struct umtx_robust_lists_params`.
- The handler only validates the size, copies the 24-byte struct, and stores three offsets in `struct thread` (`td_rb_list`, `td_rbp_list`, `td_rb_inact`). At thread exit the kernel walks those user lists. **[S6]**

**Condition variables**
- `8 CV_WAIT`, `9 CV_SIGNAL`, `10 CV_BROADCAST`.
- CV waits take a mutex pointer in `uaddr1` and a timeout in `uaddr2`; they can block.

**Semaphores**
- Legacy `19 SEM_WAIT`, `20 SEM_WAKE` are deprecated.
- `23 SEM2_WAIT`, `24 SEM2_WAKE` operate on `struct _usem2` (8 bytes: `_count`, `_flags`).
- `UMTX_OP_SEM_WAKE` / `SEM2_WAKE` return 0; the count change is the observable. **[S6]**

### 2.4 Structures and flags (FreeBSD 11, LP64)

```c
struct umutex {                 /* 0x20 bytes */
    volatile int32_t m_owner;   /* +0x00 */
    uint32_t         m_flags;   /* +0x04 */
    uint32_t         m_ceilings[2]; /* +0x08 */
    uintptr_t        m_rb_lnk;  /* +0x10 */
    uint32_t         m_spare[2];/* +0x18 */
};

struct urwlock {                /* 0x20 bytes */
    volatile int32_t rw_state;  /* +0x00 */
    uint32_t         rw_flags;  /* +0x04 */
    uint32_t         rw_blocked_readers; /* +0x08 */
    uint32_t         rw_blocked_writers; /* +0x0c */
    uint32_t         rw_spare[4];        /* +0x10 */
};

struct _usem2 {                 /* 0x08 bytes */
    volatile uint32_t _count;   /* +0x00 */
    uint32_t          _flags;   /* +0x04 */
};

struct umtx_robust_lists_params { /* 0x18 bytes */
    uintptr_t robust_list_offset;      /* +0x00 */
    uintptr_t robust_priv_list_offset; /* +0x08 */
    uintptr_t robust_inact_offset;     /* +0x10 */
};
```

`umutex.m_owner` is a 32-bit TID; the low 32 bits of a 64-bit dump are the signal. `UMUTEX_CONTESTED = 0x80000000`; robust markers are `0x80000010` (`OWNERDEAD`) and `0x80000011` (`NOTRECOV`). **[S3][S6]**

| `UMTX_SHM_*` flag | Value |
|---|---:|
| `UMTX_SHM_CREAT` | `0x0001` |
| `UMTX_SHM_LOOKUP` | `0x0002` |
| `UMTX_SHM_DESTROY` | `0x0004` |
| `UMTX_SHM_ALIVE` | `0x0008` |

Exactly one of the four must be set; otherwise `umtx_shm()` returns `EINVAL`. **[S6]**

### 2.5 What the local logs actually prove

This matters because the task brief and the saved probes disagree.

| Artifact | What it calls | What the log records |
|---|---|---|
| `payload.probe4.js` | `umtx_op_wake`: `[obj, 13, 1, 0, 0]` | tag `umtx_op_wake`, ret 0. Op **13** is `RW_WRLOCK`, not `WAKE_PRIVATE`. |
| `payload.probe5.js` | `umtx_shm_creat`: `[0, 16, 1, key, 0]` | Op **16** is `WAKE_PRIVATE`, not SHM; `obj=0` and `val=1` make it a degenerate wake. |
| `payload.probe6.js` | `umtx_shm_creat`: `[0, 25, 1, key, 0]` | One run returned **0** (`host.log:6919`); later runs returned **−1** (`host.log:6965…7535`). |

Consequences:

- The saved artifacts prove **syscall 454 is reachable** and **some op returned 0**. They do **not** independently prove op 16, and they do **not** prove op 25 was the 0.
- `host.log:6919` is the only op-25-tagged 0. The key pointer, the `op` argument, and the returned fd were not logged; probe files are untracked and have no history. A 0 from a stub, a real fd 0, and a changed probe version are all consistent with the record.
- The control `open("/nonexistent")` → −1 with `POC_ERRNO value=0` (`host.log:7107,7110`) confirms the raw stub bypasses errno. A `-1` on op 25 therefore cannot be classified from the existing logs.

**Recommendation:** treat “op 16 returns 0” as operator-confirmed for planning, but re-run with the `op` and key address logged before citing it in a writeup. The probes in §6 do that.

---

## 3. CVE-2024-43102 / FreeBSD-SA-24:14.umtx

### 3.1 Advisory facts

| Field | Value |
|---|---|
| Advisory | FreeBSD-SA-24:14.umtx, announced 2024-09-04 |
| CVE | CVE-2024-43102 |
| Topic | `umtx` kernel panic or use-after-free |
| Affected | FreeBSD 11.0 through 14.1 (code introduced in 11.0); officially supported branches at disclosure |
| Fixed | stable/13, stable/14, releng/13.3-p6, 13.4-RC2-p1, 14.0-p10, 14.1-p4 |
| CVSS | NVD 10.0; CNA 9.8 |
| Impact | Kernel panic or UAF; potential code execution or Capsicum sandbox escape |

Sources: **[S8][S13]**. The FreeBSD Foundation audit labels it CAP-01 and notes the same refcount pattern as CVE-2019-5607 (FreeBSD-SA-19:17.fd). **[S12]**

### 3.2 Root cause

`umtx_shm()` handles four sub-ops. For `DESTROY`:

1. `umtx_shm_find_reg()` takes `umtx_shm_lock`, increments `ushm_refcnt`, releases the lock.
2. `umtx_shm_unref_reg(reg, true)` re-takes the lock and **unconditionally** drops the “registry” reference tied to `USHMF_REG_LINKED`, removing the entry.
3. `umtx_shm_unref_reg(reg, false)` drops the caller’s reference.

Because the lock is dropped between steps 1 and 2, two threads can both pass `find_reg()` before either reaches `unref_reg(true)`. Both then drop the single registry reference. The pre-fix code:

```c
static bool
umtx_shm_unref_reg_locked(struct umtx_shm_reg *reg, bool force)
{
    bool res;

    mtx_assert(&umtx_shm_lock, MA_OWNED);
    KASSERT(reg->ushm_refcnt > 0, ("ushm_reg %p refcnt 0", reg));
    reg->ushm_refcnt--;
    res = reg->ushm_refcnt == 0;
    if (res || force) {
        if ((reg->ushm_flags & USHMF_REG_LINKED) != 0) {
            TAILQ_REMOVE(&umtx_shm_registry[reg->ushm_key.hash],
                reg, ushm_reg_link);
            reg->ushm_flags &= ~USHMF_REG_LINKED;
        }
        if ((reg->ushm_flags & USHMF_OBJ_LINKED) != 0) {
            LIST_REMOVE(reg, ushm_obj_link);
            reg->ushm_flags &= ~USHMF_OBJ_LINKED;
        }
    }
    return (res);
}
```

The fix checks `USHMF_LINKED` before removing and only decrements when the caller actually owns the registry reference (`commit 62f40433ab47`). **[S9][S10]**

### 3.3 Race and exploit requirements

Minimal race (accessvector):

- Two threads call `UMTX_SHM_DESTROY` on the same key.
- A third thread calls `UMTX_SHM_LOOKUP` at the right moment.
- The lookup can allocate a `struct file` whose `f_data` points at a freed `struct shmfd` — a dangling file object — because `shm_hold()` runs after the object was freed.

Detection in the reference PoC:

```c
/* two DESTROY threads, one LOOKUP thread */
if (!a_result && !b_result && c_result > 0) {
    /* reallocate the freed shmfd with a known pattern ... */
    if (0x41414141 == (seals = fcntl(c_result, F_GET_SEALS)))
        /* success */
}
```

FreeBSD exploitation path: turn the UAF into a double-free, then alias a `cap_ioctls_limit()` buffer with a `struct ucred` (`shmfd` is 208 bytes, `ucred` 256, same malloc bucket), edit `cr_uid`/`cr_ref`, and `setresuid(0,0,0)`. **[S11]**

PS5 exploitation path (public UMTX jailbreak): the double-free is used to overlap a `vm_object` backing a kernel thread stack with an `mmap` mapping, giving a window into the stack; pipe `iovec` pointers then give arbitrary kernel read/write, upgraded to an IPv6 `pktoptions` primitive. Kernel text is XOM, CFI is enforced, and the hypervisor write-protects the kernel, so the public chain is data-only: root + sandbox escape, not kernel code execution. **[S16]**

Operational requirements:

- A valid process-shared key address. `umtx_key_get(addr, TYPE_SHM, PROCESS_SHARE, ...)` accepts any mapped address; the mapping type matters for cross-process lookup, not for the initial create.
- `_umtx_op` op 25 must be reachable.
- At least three threads and two or more CPUs; PS5 reports 16 CPUs (`HW_NCPU`).
- Kernel heap grooming; the race window is between `find_reg` and `unref_reg(true)`.
- A crash-tolerant test console: losing the race can panic the kernel.

### 3.4 PS5 status

| Firmware | Status | Evidence |
|---|---|---|
| 1.00–7.61 | Vulnerable; public chains exist (BD-J, Lua, WebKit) | PS5Dev README; psdevwiki; wololo **[S15][S16][S17]** |
| 8.00 | Patched (reported by flatz) | psdevwiki “Patched: Yes since PS5 FW 8.00”; wololo/PSXHAX **[S15][S17][S18]** |
| 14.00 (2026-09-16) | Not vulnerable by inheritance | release date; no contrary evidence **[S28]** |
| 14.10 | Op 25 reported as a non-functional stub | community probes 151a–152k **[S19][S20][S21]** |

The 14.10 evidence is not clean: probe 110a returned −1 for a heap key, while 152k returned 0 for a valid address and −1 for `0`/`0xDEAD`; the repo’s summary attributes the difference to argument delivery. Treat “14.x SHM is a stub” as a **hypothesis** until P1/P2 reproduce it on 14.00. **[S19][S20][S21]**

The 8.00 change may have been both the upstream refcount fix **and** removal/blocking of the access path. Zecoxao’s quoted claim is that Sony “accidentally fixed” it by patching syscall/libkernel access from WebKit, BD-J, and PS2 games. Either way, 14.00 is past the fix. **[S17]**

### 3.5 Verdict for 14.00

**CVE-2024-43102 is not a viable Phase 2 candidate on 14.00.** Do not budget a race harness unless a cheap reachability probe shows a **real** op-25 create (fd that supports `ftruncate`/`mmap`) *and* you are willing to use a disposable console to test whether the refcount fix is absent. The probability is low: the upstream fix is reported present, and 14.x behavior looks stubbed.

**Code presence is not reachability.** A 14.00 kernel may still contain a `umtx_shm` function — Sony’s fork is not source-clean — but the refcount fix and/or the stub/block can make the bug unreachable. Only a dump (WS5) can distinguish “removed” from “present but patched”; the probe plan distinguishes “reachable” from “stubbed” from the sandbox.

The remaining reason to probe op 25 is **surface mapping**, not CVE exploitation: if it is real, it is still an allocator/registry path worth understanding; if it is a stub, it closes WS2 cleanly.

---

## 4. Other `umtx` bugs relevant to FreeBSD 9/11-era code

### 4.1 CVE search result

NVD keyword `umtx` returns exactly one CVE: **CVE-2024-43102**. The FreeBSD advisory index contains exactly one `umtx` advisory: **SA-24:14**. There is no FreeBSD CVE for PI-mutex, robust-list, CV, or semaphore memory corruption. **[S13][S25]**

### 4.2 Post-11.0 `kern_umtx.c` fixes

| Commit / date | Area | Effect | Applicable to 11.0? | Security value |
|---|---|---|---|---|
| `62f40433` 2024-09-04 | SHM refcount | UAF/double-free | Yes (11.0–14.1) | **Critical**; fixed on PS5 8.00 |
| `c3e6dfe5` 2024-09-04 | SHM refcount overflow | Hardening against future leaks | Yes | None by itself |
| `f6607778` 2024-11-13 | PP mutex chain busy | Recursion/lockup | Code path exists in 11.0 | DoS only |
| `4b794439` 2025-02-22 | `do_lock_pp` / `do_set_ceiling` | Spurious CAS → sleep forever | Code path exists | DoS only |
| `df436036` 2025-02-17 | `do_sem2_wake` | Sleep while holding busied key → livelock | Code path exists | DoS only |
| `75be7006` 2026-07-27 | PI mutex vs exiting thread | `KASSERT(TAILQ_EMPTY)` panic; possible stale-list UAF if `INVARIANTS` off | Code introduced 2016-05-17, present in 11.0 | **Residual lead**, unproven |
| `768f6373` 2022-08-26 | COMPAT_FREEBSD10 semaphore | Infinite wait | Only COMPAT_FREEBSD10 | DoS only |
| `524f1bf7` 2026-11-10 | Clockid validation | Uninitialized memory with `CLOCK_TAI` | `CLOCK_TAI` not in 11.0 | Not applicable |
| `3379d9b5` 2023-12-26 | `suword32` error checks | Robustness | Yes | None demonstrated |

Source: cgit `kern_umtx.c` log **[S25]**.

### 4.3 FreeBSD 11.0 vs 11.4

A diff of `release/11.0.0` to `releng/11.4` `kern_umtx.c` shows timeout/EINTR/rwlock handling changes and style fixes, but **no additional memory-safety fix**. A vanilla 11.0 fork therefore has no known `umtx` memory-corruption bug other than SHM. **[S6]**

### 4.4 Robust lists and PI mutexes specifically

- `umtx_robust_lists()` performs no validation beyond the 24-byte size; it stores three user-controlled offsets in the thread. At exit, `umtx_handle_rb()` does `copyin()` of a `struct umutex`, reads the robust link, and calls `do_unlock_umutex()` on the user address. Faults are handled; the writes are to user memory. No kernel pointer is derived from the offsets.
- PI/PP mutex paths allocate `umtx_pi` objects and manipulate wait queues; the known fixes are deadlock/assertion bugs, not UAF or OOB.
- CV and SEM2 paths have wait/wake races (lost wakeups, hangs), not memory corruption.

**Conclusion:** the only residual `umtx` lead with a plausible memory-corruption path is the PI-mutex/exiting-thread race in §4.5; everything else known is DoS or functional. Sony-specific changes remain the largest unknown.

### 4.5 Residual lead — PI mutex vs exiting thread (2026 fix, 2016 code)

Commit `75be7006` (2026-07-27) adds a `P_WEXIT` / `TDB_EXIT` check in `umtxq_sleep_pi()` before `umtx_pi_setowner()`. Without it, a thread that has already entered `umtx_thread_exit()` can be made the owner of a PI mutex:

```c
/* releng/13.3 and release/11.0, pre-fix */
td1 = tdfind(owner, shared ? -1 : td->td_proc->p_pid);
if (td1 != NULL) {
    if (pi->pi_owner == NULL)
        umtx_pi_setowner(pi, td1);   /* may be an exiting thread */
    PROC_UNLOCK(td1->td_proc);
}
```

`umtx_pi_setowner()` inserts the `umtx_pi` into the owner’s `uq_pi_contested` TAILQ. The exiting thread does not disown it, so a later `umtx_thread_alloc()` sees:

```c
KASSERT(TAILQ_EMPTY(&uq->uq_pi_contested),
    ("uq_pi_contested is not empty"));
```

**Why it might be more than a panic:**

- With `INVARIANTS` off, the `KASSERT` is compiled out. The `struct thread` (and its `td_umtxq`) is reused from the UMA cache; `umtx_thread_alloc()` does not re-initialize `uq_pi_contested`, so the stale list survives into the next thread.
- `umtx_repropagate_priority()` and `umtx_pi_adjust_thread()` walk `uq_pi_contested`; a stale or reclaimed `umtx_pi` gives kernel reads/writes of `pi_link`, `pi_owner`, and `pi_blocked`.
- The attacker controls the mutex owner word (`m_owner`) and can create/exit threads, so the race is between the owner’s exit and a contender’s `MUTEX_LOCK` on a PI mutex.
- PS5 14.00 (2026-09-16) is close to the fix date (2026-07-27). A frozen 11.0 fork is unlikely to contain the fix, but this is **not verified**.

**Caveats:**

- The public commit frames the symptom as an assertion, not a UAF; there is no CVE, no FreeBSD SA, and no public PoC.
- It needs native threads (`thr_new`/`thr_create`) and a lost race; a bad run can panic the console.
- It is the only WS2 lead worth a dedicated experiment after the cheap SHM/mutex probes, and only on a disposable console.

---

## 5. Obtaining the full `_umtx_op` wrapper or errno under XOM

### 5.1 Why the raw stub bypasses errno

The local chain calls `libkernel_base + lk_close + 7` (14.00: `lk_close = 0x1c500`, so `+0x1c507`) with `rax` set to the syscall number. This enters the libkernel stub after its `mov rax, <n>` prologue. The control probe:

```
open("/nonexistent_galberik") -> -1
errno()                      -> 0
```

proves the error path that populates the TLS `errno` is not executed (or writes somewhere else). `lk_errno = 0xf890` is the address of `__error`; `boot.js` calls it and reads `*ptr`. **[S29][S30][S32][S33]**

### 5.2 What XOM does and does not block

- XOM blocks **reading instruction bytes**. It does **not** block executing them. A known wrapper address can be called.
- ELF headers, `PT_DYNAMIC`, `DT_HASH`/`DT_GNU_HASH`, `.dynsym`, `.dynstr`, export tables, and GOT entries are **data**, normally readable. The existing `ERRNO_GOT` / `STRERROR_GOT` reads prove WebKit’s data is readable; the DynELF parser’s ELF-header read got far enough to OOM, so libkernel data is readable too.
- Therefore the problem is **finding the offset**, not reading the code.

### 5.3 Option A — NID lookup in readable data (recommended)

The PS5 SDK NID database maps:

| Symbol | NID |
|---|---|
| `_umtx_op` | `04AjkP0jO9U` |
| `__error` | `9BcDykPmo1I` |
| `getpid` | `HoLVWNanBBc` |

`aerolib.csv` **[S22]**; `ps5-payload-dev/sdk` generates a `_umtx_op` stub **[S23]**. The elfldr `pt_errno()` independently uses `9BcDykPmo1I` for `__error`, and `pt_syscall()` uses `HoLVWNanBBc` for `getpid`, so the NID set is coherent.

**Plan:**

1. Start from the known libkernel base (already derived from `__error` at `lk_errno = 0xf890`).
2. Parse the ELF dynamic section; locate `DT_HASH` (tag 4), `DT_SYMTAB` (6), `DT_STRTAB` (5), `DT_STRSZ` (10). If `DT_HASH` is absent, parse `DT_GNU_HASH` (`0x6ffffef5`).
3. Look up the **NID string** `04AjkP0jO9U` (not the human name) with the SysV ELF hash. PS5 exports are NID-keyed; if the NID is absent, try the human name `_umtx_op` as a fallback (a few modules keep both).
4. Call `libkernel_base + st_value` as `_umtx_op`; the wrapper sets `errno` on failure.
5. Validate the parser first by resolving `__error` (`9BcDykPmo1I`): the result RVA must equal `lk_errno` (`0xf890` on 14.00). If it does not, the parser is wrong (wrong module, GNU hash, or NID table).

**Fixing the OOM:** `find_libkernel_symbol()` in `boot.js` reads the whole hash table in one `read_memory`:

```js
const table = read_memory(base + hash, 8 + nbucket * 4 + nchain * 4, 'ELF_HASH');
```

For a large `nchain` this allocates megabytes in the already-tight stage. Replace with:

- read the 8-byte header;
- read only the one bucket entry (`4` bytes);
- follow the chain one `4`-byte entry at a time;
- read each 24-byte symbol and an 11-byte name;
- cap iterations (e.g. 256) and `nchain` sanity bounds.

This keeps every allocation tiny and should fit the stage. The parser is currently dead code: `LIBKERNEL_UMTX` is never assigned (`payload.probe9.js` reads it but nothing sets it), so this path has not actually been exercised.

**Module caveat:** `_umtx_op` may live in `libkernel`, while `libkernel_sys` is the handle `0x2001`. The base derived from `__error` is the right module for `__error`; if `_umtx_op` is not found there, resolve the `libkernel_sys` base separately (e.g. via a GOT import or a module handle) and retry.

### 5.4 Option B — NID `dlsym`

Try `dlsym(0x2001, "04AjkP0jO9U", &out)` rather than a human name. Phase 1’s `dlsym(0x2001, "sceKernelGetModuleListInternal", &out)` used a name; PS5 exports are NID-keyed, so the call may have failed on the argument, not on the sandbox.

**Probability: low.** A 14.10 probe suite reports syscall 591 (`dynlib_dlsym`) gated for 80 handle/NID combinations, and syscalls 660/594 also fail; only 593 (`dynlib_get_info`) works. The 14.10 test used names such as `printf`/`malloc` rather than 11-character NIDs, so it is not a clean NID test, but the gate is real. One cold-boot attempt is cheap; do not build a plan around it. **[S19]**

### 5.5 Option C — offline 14.00 libkernel dump (best long-term)

WS5 remains the highest-value path:

- Obtain a 14.00 `libkernel.sprx` (jailbroken second console + dumper, PUP extraction with keys, community dump, or chunked data-page dumper).
- Read `_umtx_op`’s export offset from `.dynsym`/NID table. Call `libkernel_base + offset`.
- The same dump gives the `umtx_op` syscall stub offset and kernel data for Phase 3.

A **data-only** dump is enough: only the ELF headers, dynamic table, hash, `.dynsym`, and `.dynstr` are needed. Text can remain XOM/unreadable. A chunked dumper that reads 0x10000 bytes per run and flushes each chunk avoids the stage OOM.

### 5.6 Option D — capture the error register after a failing syscall

The PS4 `fast_syscall` documentation says `rax` is the errno on error and that `rax`/`rdx` carry the return value; the dayzerosec PS4-port article confirms FreeBSD’s carry-flag convention and Sony’s clearing of `r8`/`r9`/`r10`. If PS5 returns `rax = -1` and parks the errno in `rdx` (or another register), we can recover it without the wrapper.

**Experiment:**

1. Run `open("/nonexistent")` via the raw stub.
2. Immediately store `rax` (existing `store_rax`) and `rdx` (needs a `mov [rdi], rdx; ret` gadget) to two output slots.
3. Expected if the hypothesis holds: `rax = -1`, `rdx = 2` (`ENOENT`).
4. Repeat with `_umtx_op(0, 25, 1, key, 0)`; a `rdx` value in `{1, 12, 14, 22, 3, 78}` classifies the failure.

Gadget search: `48 89 17 C3` (`mov [rdi], rdx; ret`) or `48 89 06 C3` (`mov [rsi], rax` variants) in a readable RX module (libSceNKWebKit or eboot). WebKit text is RX, not XOM; the 14.10 research found `mov [rdi], rax; ret` and `mov [rsi], rax; ret` in eboot, but did not search for a store-`rdx` form. **[S19][S26][S27]**

This is the cheapest way to settle the errno question if the parser route stalls.

### 5.7 Option E — TLS sentinel

Write a sentinel into `*__error()` before the syscall and read it after. If the raw stub’s error path writes errno, the sentinel changes; if it stays, the path is bypassed. This requires a userland arbitrary write to the TLS slot (a store gadget plus the `__error()` pointer); it is more work than Option D and yields less information. Keep as a confirmation, not a first step.

### 5.8 Option F — behavioral oracle

Because almost every `umtx` success returns 0, use **user-memory side effects** as the signal:

| Op | Side effect | Positive signal |
|---|---|---|
| `4/5 MUTEX_*LOCK` | writes owner TID to `m_owner` | word changes 0 → TID |
| `6 MUTEX_UNLOCK` | clears owner | word returns to 0 |
| `12/13 RW_*LOCK` | writes `rw_state` | state becomes reader count / `0x80000000` |
| `14 RW_UNLOCK` | clears state | state 0 |
| `24 SEM2_WAKE` | increments `_count` | count 0 → 1 |
| `23 SEM2_WAIT` | decrements `_count` | count 1 → 0 |
| `26 ROBUST_LISTS` | stores offsets | ret 0 (no memory change) |
| `25 SHM_CREAT` | allocates fd | fd ≥ 0, `ftruncate` works |

This is the practical answer to “positive returns only”: extend the rule to “positive return **or** deterministic memory side effect with a control.”

### 5.9 Recommendation order

1. **Option A** — NID DynELF parser, validated against `__error`.
2. **Option C** — offline/data-only libkernel dump (parallel WS5).
3. **Option D** — `rdx` capture, as a one-run experiment.
4. **Option B** — NID `dlsym`, one cheap run.
5. **Option E/F** — only as confirmation or when a specific op needs classification.

---

## 6. Concrete probe plan

### 6.1 Principles

- **One cold boot per run.** Guide reloads reuse the WebContent process and its spray; later runs are unreliable.
- **Log the op and every address.** The existing logs cannot distinguish 0-from-stub, fd 0, and a changed payload because they omit the op/key.
- **Pre-map buffers in `poc_prepare`** with `mmap`, zero them, and register them with `probe_output()`.
- **Prefer memory side effects** over return values (§5.8).
- **Avoid blocking calls** unless a timeout and a waker exist. Never call `WAIT`/`MUTEX_LOCK` on an object that may be held.
- **Do not close fd 0 blindly.** If a create returns 0, validate with `ftruncate` first.
- **Keep the chain short.** A 2–3 call round-trip is acceptable; split across cold boots if the stage OOMs.

### 6.2 P0 — `getrlimit(RLIMIT_UMTXP)` (LOW risk)

`umtx_shm_create_reg()` is gated by `chgumtxcnt(cred->cr_ruidinfo, 1, lim_cur(td, RLIMIT_UMTXP))`. `RLIMIT_UMTXP` is **14**; `getrlimit` is syscall **194** (`0xc2`) on FreeBSD 11 amd64. **[S6][S24]**

```c
struct rlimit { uint64_t rlim_cur; uint64_t rlim_max; };  /* 16 bytes */
getrlimit(14, &rl);
```

Expected: ret 0, dump `rl`. Interpretation:

| `rlim_cur` | `rlim_max` | Meaning |
|---:|---:|---|
| 0 | 0 | SHM create impossible (hard limit 0) |
| 0 | ∞ | Soft 0, hard ∞; try `setrlimit(14, {1, ∞})` (syscall 195) then P2 |
| >0 | ≥cur | Limit is not the blocker |

This one call can explain a `-1` create without any `umtx` ambiguity.

### 6.3 P1 — SHM dispatch fingerprint (`UMTX_SHM_ALIVE`) (LOW risk)

```c
addr = mmap(NULL, 0x4000, PROT_READ|PROT_WRITE,
            MAP_PRIVATE|MAP_ANON, -1, 0);   /* and a second run with MAP_SHARED|MAP_ANON */
memset(addr, 0, 0x4000);
ret = _umtx_op(0, 25, UMTX_SHM_ALIVE /* 8 */, addr, 0);
```

`umtx_shm_alive()` only does a `vm_map_lookup(VM_PROT_READ)` and returns 0 if the object exists and is not `OBJ_UMTXDEAD`. It does not allocate, does not touch the registry, and cannot race. **[S6]**

| `ret` | Interpretation |
|---:|---|
| 0 | Op 25 dispatch exists and the ALIVE path is reachable (real 11+ code **or** a stub) |
| −1 | Op 25 absent, removed, or denied before the handler |

Run once with a **private** mapping and once with **`MAP_SHARED|MAP_ANON`**. A Sony patch that requires a shared object would show a difference; upstream 11.0 does not check `OBJ_ONEMAPPING` for `PROCESS_SHARE`, so both should behave the same on vanilla code.

### 6.4 P2 — SHM create: stub vs real (LOW/MEDIUM risk)

```c
ret1 = _umtx_op(0, 25, UMTX_SHM_CREAT /* 1 */, addr1, 0);
ret2 = _umtx_op(0, 25, UMTX_SHM_CREAT /* 1 */, addr2, 0);

if (ret1 >= 0) {
    /* real shm fd supports ftruncate and mmap; a stub's 0 is fd 0 (stdin/pipe) */
    rv_trunc = ftruncate(ret1, 0x1000);          /* syscall 0x1e0 */
    rv_map   = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE,
                    MAP_SHARED, ret1, 0);        /* syscall 0x1dd */
}
```

Use two **different, page-aligned, logged** keys. This is the discriminator the existing probe lacks.

| `ret1` | `ret2` | `ftruncate(ret1)` | Interpretation |
|---:|---:|---:|---|
| ≥3 | different ≥3 | 0 | **Real SHM**: subsystem and limits allow; close/destroy after |
| 0 | 0 | −1 | **Stub** (14.10-like): no fd allocation; WS2 SHM is dead |
| 0 | ≥3 | 0 | Real, fd 0 was free; treat as real |
| −1 | −1 | — | Denied/absent/limit; check P0 and P1 |
| 0 | 0 | 0 | Ambiguous; re-run with a pre-closed fd 0 and a third key |

If real, follow with `DESTROY` on both keys and `close` the fds. Do **not** race them on 14.00; the refcount fix is expected.

### 6.5 P3 — normal mutex round-trip (LOW risk)

```c
m = mmap(...); memset(m, 0, 0x40);           /* struct umutex at m */
r1 = _umtx_op(m, 4, 0, 0, 0);                /* MUTEX_TRYLOCK */
r2 = _umtx_op(m, 6, 0, 0, 0);                /* MUTEX_UNLOCK */
/* dump m[0..0x20] after each */
```

Expected on a functional op:

- `r1 = 0`, `m_owner` low 32 bits = current TID (nonzero), `m_flags = 0`;
- `r2 = 0`, `m_owner = 0`.

If `r1 = −1` and `m_owner` stays 0, the op is denied/absent. `MUTEX_LOCK` (5) is equivalent on an uncontended mutex; `TRYLOCK` is safer because it cannot sleep. **[S6]**

### 6.6 P4 — PI mutex (MEDIUM risk)

```c
m = mmap(...); memset(m, 0, 0x40);
*(uint32_t *)(m + 4) = 0x0004;               /* UMUTEX_PRIO_INHERIT */
r1 = _umtx_op(m, 5, 0, 0, 0);                /* MUTEX_LOCK */
r2 = _umtx_op(m, 6, 0, 0, 0);                /* MUTEX_UNLOCK */
```

Expected: `r1 = 0`, owner = TID; the kernel allocates a `umtx_pi`; `r2 = 0`, owner 0. Uncontended and single-threaded, so it cannot deadlock. If `r1 = −1`, the PI path is denied or unsupported.

A PP mutex variant (`m_flags = 0x0008`, `m_ceilings[0]` set) may return `EPERM` because raising a thread priority to the ceiling needs privilege. Treat that as expected, not a bug.

### 6.7 P5 — RW lock round-trip (LOW risk)

```c
rw = mmap(...); memset(rw, 0, 0x40);         /* struct urwlock */
r1 = _umtx_op(rw, 12, 0, 0, 0);              /* RW_RDLOCK, val=0 flags */
r2 = _umtx_op(rw, 14, 0, 0, 0);              /* RW_UNLOCK */
/* dump rw_state @ +0 */
```

Expected: `r1 = 0`, `rw_state = 1` (one reader); `r2 = 0`, `rw_state = 0`. A zeroed lock is free, so no blocking.

### 6.8 P6 — SEM2 round-trip (LOW risk)

```c
sem = mmap(...); memset(sem, 0, 0x10);       /* struct _usem2 */
r1 = _umtx_op(sem, 24, 0, 0, 0);             /* SEM2_WAKE */
r2 = _umtx_op(sem, 23, 0, 0, 0);             /* SEM2_WAIT; count is 1, no timeout needed */
/* dump _count @ +0 */
```

Expected: `r1 = 0`, `_count = 1`; `r2 = 0`, `_count = 0`. If `_count` stays 0, the op is denied/absent. Do not call `SEM2_WAIT` first on a zero count without a timeout; it would block.

### 6.9 P7 — robust lists (MEDIUM risk)

```c
p = mmap(...); memset(p, 0, 0x18);           /* struct umtx_robust_lists_params */
r = _umtx_op(0, 26, 24, p, 0);               /* val = sizeof(struct) */
```

Expected on FreeBSD 11: `r = 0` (it only stores three zeros). `val = 32` should return `EINVAL`; `val = 0` also returns 0. This op changes thread-exit behavior: with all offsets zero, `umtx_cleanup_rb_list()` should skip; still, run it last in a session and do not combine it with a thread that exits unexpectedly. The 14.10 probe got `−1` for all sizes, which may mean the op was removed or the `uaddr1` argument was not delivered. **[S19]**

### 6.10 P8 — op-table boundary (LOW risk)

```c
_umtx_op(valid_obj, 0,  0, 0, 0);   /* FreeBSD 11: RESERVED0 -> EOPNOTSUPP */
_umtx_op(valid_obj, 26, 0, 0, 0);   /* ROBUST_LISTS, if supported */
_umtx_op(valid_obj, 27, 0, 0, 0);   /* FreeBSD 11: EINVAL */
_umtx_op(valid_obj, 28, 0, 0, 0);   /* FreeBSD 11: EINVAL */
```

If 27/28 return 0, the table is 13+ (unexpected for a FreeBSD 11 fork); if 0 returns 0, the table is newer or a stub. Use a valid mapped object and zero buffers; no allocation.

### 6.11 P9 — wake with a real waiter (defer; needs threads)

`UMTX_OP_WAKE`/`WAKE_PRIVATE` return **0**, not a count in FreeBSD 11/13 (`kern_umtx_wake()` ignores `umtxq_signal()`’s result). A wake probe therefore cannot produce a positive count; use a waiting thread and a state change instead. **[S6][S7]**

This requires `thr_new`/`thr_create` and a native child. A 14.10 community report claims `thr_create(430)` works with a crafted context and that `_umtx_op` WAIT/WAKE can gate children; local 14.00 has not confirmed `thr_new`. Treat as later work, not a first probe. **[S19]**

### 6.12 P10 — PI mutex vs exiting-thread race (HIGH risk, defer)

Only if P4 shows the PI-mutex path works and native threads are available.

Sketch:

1. Create a PI mutex (`m_flags = UMUTEX_PRIO_INHERIT`) with `m_owner` set to a TID that is about to exit.
2. Have a contender call `MUTEX_LOCK` (5) while the owner executes `umtx_thread_exit()`.
3. If the contender wins, the kernel calls `tdfind(owner)` and `umtx_pi_setowner()` on the exiting thread, inserting the `umtx_pi` into its `uq_pi_contested`.
4. The exiting thread does not disown it; the `struct thread` (and `td_umtxq`) is reused from the UMA cache; `umtx_thread_alloc()` does not re-initialize the list and sees a non-empty `uq_pi_contested`.
5. With `INVARIANTS` off, the stale list may be walked later (`umtx_repropagate_priority`, `umtx_pi_adjust_thread`).

Expected signal: a kernel panic or list-corruption crash, not a positive return. This is a crash-driven probe; there is no clean userland oracle. Run it only on a disposable console, with the interpretation printed **before** the lethal call, and expect one run per cold boot.

Requirements: native thread creation with controllable TID/exit timing (`thr_new`/`thr_create`), CPU pinning (`cpuset_setaffinity`), and many iterations. Do not attempt this before P3/P4 confirm that `MUTEX_LOCK` and the PI path work from WebContent.

### 6.13 Verdict matrix for WS2

| P0 `rlim_cur` | P1 ALIVE | P2 create | P2 `ftruncate` | Verdict |
|---:|---:|---:|---:|---|
| 0 | 0 | 0 | −1 | SHM is a stub and the limit is 0; **WS2 SHM dead** |
| 0 | 0 | −1 | — | Dispatch exists but the limit blocks; try `setrlimit` once |
| >0 | 0 | ≥3 | 0 | **Real SHM**; subsystem reachable; do not race on 14.00 without a patch check |
| >0 | 0 | 0 | −1 | Stub; dead |
| any | −1 | −1 | — | Op absent/denied; dead |

### 6.14 Safety notes

- A bad `umtx` call can hang a thread (WAIT, MUTEX_LOCK, CV_WAIT, SEM_WAIT) or panic the kernel (SHM race, robust-list misuse).
- Use a dedicated test console. Save the panic text if visible; it is a data point.
- Do not probe `reboot`, `mount`, `setuid`, or destructive ioctls.
- A user-space fault in a native child thread can kill the whole process on 14.10; keep every pointer mapped and valid. **[S19]**

---

## 7. Decision and next actions

**WS2 decision:** close the CVE-2024-43102 line as **not applicable to 14.00**. Keep WS2 open only as a surface-mapping side task.

**Next actions, in order:**

1. **Run P0 + P1 on a cold boot.** This is the cheapest way to turn the ambiguous op-25 result into a fact.
2. **If P1 = 0, run P2 with two logged keys and `ftruncate`.** If it is a stub, write “SHM dead on 14.00” and stop.
3. **Run P3/P5/P6 in separate cold boots** to map which ops are functional from WebContent. These are DoS-free and give memory side effects.
4. **Implement Option A (NID DynELF, validated against `__error`)** — this unblocks errno for all Phase 2 probes, not just `umtx`.
5. **In parallel, push WS5 for a 14.00 libkernel/data dump.** That is the only way to verify Sony’s `kern_umtx.c` changes and to get the `_umtx_op` and syscall-stub offsets.
6. **Deprioritize WS2 race work.** Do not build a three-thread SHM harness on 14.00 unless P2 shows a real fd **and** a disposable console is available for a patch-detection race.

**Residual lead:** the PI-mutex/exiting-thread race (§4.5) is the one non-SHM item that could produce memory corruption. It is not a known CVE, the public fix only mentions an assertion, and it needs native threads plus a lost race. Keep it as a low-probability follow-up: confirm P4 and thread creation first, then run a crash-driven experiment on a disposable console.

**What would change the verdict:**

- P2 returns a real fd that survives `ftruncate`/`mmap`, **and** a race on a disposable console panics/UAFs. That would mean the 8.00 patch was access-only and the refcount bug survived. Probability: low.
- P10 produces a reproducible panic or stale-list effect with `INVARIANTS` off, and the faulting object is attacker-influenced. That would turn the PI race into a real candidate.
- A 14.00 libkernel/kernel dump shows a Sony-specific `umtx` change with a memory-safety bug. Probability: unknown; this is the main reason to keep WS2 on life support.
- A new FreeBSD `umtx` CVE appears that predates 8.00 and was not backported. Monitor the FreeBSD advisory feed.

---

## 8. Sources

| ID | Source |
|---|---|
| S1 | FreeBSD stable/9 `sys/sys/umtx.h` — https://raw.githubusercontent.com/freebsd/freebsd-src/stable/9/sys/sys/umtx.h |
| S2 | FreeBSD release/10.3.0 `sys/sys/umtx.h` — https://raw.githubusercontent.com/freebsd/freebsd-src/release/10.3.0/sys/sys/umtx.h |
| S3 | FreeBSD stable/11 `sys/sys/umtx.h` — https://raw.githubusercontent.com/freebsd/freebsd-src/stable/11/sys/sys/umtx.h |
| S4 | FreeBSD stable/12 `sys/sys/umtx.h` — https://raw.githubusercontent.com/freebsd/freebsd-src/stable/12/sys/sys/umtx.h |
| S5 | FreeBSD stable/13 `sys/sys/umtx.h` — https://raw.githubusercontent.com/freebsd/freebsd-src/stable/13/sys/sys/umtx.h |
| S6 | FreeBSD release/11.0.0 `sys/kern/kern_umtx.c` — https://raw.githubusercontent.com/freebsd/freebsd-src/release/11.0.0/sys/kern/kern_umtx.c |
| S7 | FreeBSD release/13.3.0 `sys/kern/kern_umtx.c` — https://raw.githubusercontent.com/freebsd/freebsd-src/release/13.3.0/sys/kern/kern_umtx.c |
| S8 | FreeBSD-SA-24:14.umtx — https://www.freebsd.org/security/advisories/FreeBSD-SA-24:14.umtx.asc |
| S9 | Fix commit `62f40433ab47` — https://github.com/freebsd/freebsd-src/commit/62f40433ab47ad4a9694a22a0313d57661502ca1 |
| S10 | SA-24:14 patch — https://security.freebsd.org/patches/SA-24:14/umtx.patch |
| S11 | Access Vector, “FreeBSD 11.0+ Kernel LPE: Userspace Mutexes (umtx)” — https://accessvector.net/2024/freebsd-umtx-privesc |
| S12 | FreeBSD Foundation Capsicum/bhyve audit (CAP-01) — https://people.freebsd.org/~emaste/audit/FreeBSD-Foundation-Code-Audit-20241114_114812.pdf |
| S13 | NVD CVE-2024-43102 — https://nvd.nist.gov/vuln/detail/CVE-2024-43102 |
| S14 | PS5 Developer Wiki, Kernel (FreeBSD 11.0, `__FreeBSD_version 1100122`) — https://www.psdevwiki.com/ps5/Kernel |
| S15 | PS5 Developer Wiki, Vulnerabilities (CVE-2024-43102; patched in 8.00) — https://www.psdevwiki.com/ps5/Vulnerabilities |
| S16 | PS5Dev/PS5-UMTX-Jailbreak README — https://github.com/PS5Dev/PS5-UMTX-Jailbreak |
| S17 | Wololo, “PS5 Kernel exploit: Flat_z implementations released…” — https://wololo.net/2024/09/14/ps5-kernel-exploit-flat_z-implementations-released-writeup-on-the-exploit-and-firmware-limitations/ |
| S18 | PSXHAX, “PS5 Vulnerable to FreeBSD Kernel Bug…” — https://www.psxhax.com/threads/ps5-vulnerable-to-freebsd-kernel-bug-webkit-memory-leak-poc-by-debty.18262/ |
| S19 | ZigZagBoi1/PS5-14.10-Research, `docs/UMTX_454_EVIDENCE.md` — https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/UMTX_454_EVIDENCE.md |
| S20 | 14.10 probe 110a result — https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/results/phase19_umtx_454/110a_umtx_shm_reachability_20261019_184821.txt |
| S21 | 14.10 probe 152k result — https://raw.githubusercontent.com/ZigZagBoi1/PS5-14.10-Research/master/results/phase19_umtx_454/152k_shm_side_channel_20261020_104543.txt |
| S22 | `zecoxao/sce_symbols` `aerolib.csv` (NIDs) — https://raw.githubusercontent.com/zecoxao/sce_symbols/main/aerolib.csv |
| S23 | `ps5-payload-dev/sdk` `sce_stubs/libkernel.c` — https://github.com/ps5-payload-dev/sdk/blob/master/sce_stubs/libkernel.c |
| S24 | FreeBSD release/11.0.0 `sys/sys/resource.h` (`RLIMIT_UMTXP = 14`) — https://raw.githubusercontent.com/freebsd/freebsd-src/release/11.0.0/sys/sys/resource.h |
| S25 | FreeBSD cgit log for `sys/kern/kern_umtx.c` — https://cgit.freebsd.org/src/log/sys/kern/kern_umtx.c?showmsg=1 |
| S26 | Dayzerosec, “Adventures of porting MUSL to PS4” — https://dayzerosec.com/blog/2020/05/23/adventures-of-porting-musl-to-ps4.html |
| S27 | Obliteration, PS4 `fast_syscall` — https://www.obliteration.net/reverse-engineering/kernel/functions/fast-syscall.html |
| S28 | PS5 firmware 14.00 release (2026-09-16) — https://www.pushsquare.com/news/2026/09/ps5s-new-firmware-update-available-to-download-now-heres-what-it-does |
| S29 | Local `PHASE1_REPORT.md` (umtx reachability, errno limitations) |
| S30 | Local `SANDBOX_MAP.md` (Batches 4–5, final probe status) |
| S31 | Local `document/en/ps5/src/core.js`, `src/poc/payload.probe4.js`, `payload.probe5.js`, `payload.probe6.js`, `payload.probe9.js` |
| S32 | Local `host.log` (lines 6919, 6965, 7007, 7066, 7107, 7110, 7305–7537) |
| S33 | Local `document/en/ps5/src/native/boot.js` (`find_libkernel_symbol`, `resolve_kernel`, errno read); `firmware/offsets/14.00.js` (`lk_close = 0x1c500`, `lk_errno = 0xf890`) |
