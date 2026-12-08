# CVE-2026-49418 (FreeBSD-SA-26:37.vm) — device pager double-insertion, PS5 14.00

Status: **new lead, probe219 prepared, not yet run on hardware.** Local-only.

## The bug

Upstream FreeBSD advisory + fix commit `2baf56862bfd` (Mark Johnston, 2026-06-22,
Security: FreeBSD-SA-26:37.vm, CVE-2026-49418, reported by slidybat, review D57743):

Unmanaged device pager objects (`OBJT_DEVICE`) keep a linked list
(`vm_object->un_pager.devp.devp_pglist`) of pages returned by
`dev_pager_getpages()`.  `msync(MS_INVALIDATE)` marks such pages invalid and
clean but does **not** remove them from page tables (they are unmanaged).  A
subsequent fault (e.g. `mlock()`) is handled by the pager, and
`dev_pager_getpages()` inserts the same page into the list **again**.  At object
deallocation the list is walked and each page is freed with
`vm_page_putfake()` → double `uma_zfree(fakepg_zone)` / queue corruption.

Upstream regression test (`tests/sys/vm/mmap_test.c`,
`mmap__device_reinsert`):

```c
fd = open("/dev/devstat", O_RDONLY);
p = mmap(NULL, pagesize, PROT_READ, MAP_SHARED, fd, 0);
mlock(p); munlock(p);
msync(p, pagesize, MS_INVALIDATE);
mlock(p); munlock(p);          /* re-fault: page re-inserted */
msync(p, pagesize, MS_INVALIDATE);
mlock(p); munlock(p);
munmap(p);                     /* free: double remove / double free */
```

In an unpatched kernel the test trips a `queue.h` assertion; in a retail
(non-INVARIANTS) kernel it is silent list corruption → `TAILQ_REMOVE` writes
through a stale `tqe_prev` (a controlled-pointer write candidate) and a
`fakepg_zone` double free.

## Why it should be live on PS5 14.00

* The fix landed 2026-06-22 on supported branches (13.x/14.x).  FreeBSD 11/12
  (Sony's base) is EOL, so the fix was never backported there.
* PS5 14.00 kernel is built 2026-09-09, but Sony's kernel is a divergent fork
  and only merges advisories it chooses to.
* The community's own assessment (`ZigZagBoi1/PS5-14.10-Research`,
  `docs/CVE-2026-49418-PS5-14.10.md`) says *"PS5 applicability unresolved"* —
  their probes never captured an `MS_INVALIDATE` return.  It is **untested**,
  not closed.

## Reachable device-pager mappings in the WebContent jail

`/dev/devstat` (the upstream test's device) is **not in the jail** (`open` = -1;
it is absent from the probe214 getdents listing).  The jail does contain three
other nodes whose `cdevsw+0x48` (`d_mmap`) creates a real device pager:

| node | mode | `d_open` | `d_mmap` | gate |
|---|---|---|---|---|
| `/dev/hmd2_cmd` | 0666 | `0x808db150` = `xor eax,eax; ret` | `0x808dbd00` | none; `pmap_kextract(*global)`; offset ignored |
| `/dev/hmd_dist` | 0666 | `0x80c17230` = `xor eax,eax; ret` | `0x80c17250` | none; `pmap_kextract(*global)`; offset ignored |
| `/dev/camera` (`luke`) | 0666 | `0x80cd41a0` (allocates a 0x70 per-open struct) | `0x80cd6c80` | `nprot ∈ {1, 0x11}`, `offset < 0x1ff0001`, 32 MiB camera buffer |

`d_mmap` handler shapes (capstone, image VAs):

```
808dbd00  call 80e05c10        ; return *global (HMD2 command page VA)
          test rax,rax; je -1
          call 80aecce0        ; VA->PA (pmap_kextract)
          mov [rdx],rax        ; *paddr = pa
          xor eax,eax; ret
```

Same for `80c17250` (via `80d3bab0`).  Neither checks `nprot` or the credential.

If the HMD2 subsystem did not allocate its command page at boot the global is
NULL and `d_mmap` returns -1; the camera buffer is the fallback.

## probe219

`document/en/ps5/src/poc/payload.probe219.js`, 5 rounds:

```
r0: open hmd2_cmd, hmd_dist, camera (O_RDONLY)
r1: mmap(0, 0x4000, PROT_READ, MAP_SHARED, fd, 0) for each
r2: read 0x20 bytes at each VA (ARW), then msync(MS_SYNC) on each
r3: msync(MS_INVALIDATE) on each              -> must be 0 for the bug
r4: mlock + munlock + munmap on the first mapping   <- corruption + free
```

Beacons `P219_MAP`, `P219_MSYNC_SYNC`, `P219_MSYNC_INVAL`, `P219` are emitted
per round, so rounds 0-3 are visible even if round 4 panics.

Decision table:

| observation | meaning |
|---|---|
| all `fd=-1` | the jail does not expose these nodes after all |
| `va=-1`, `fd>=0` | `d_mmap` returned -1 (HMD2 page not allocated); try camera-only |
| `va>0`, `msync sync=-1` | msync denied in the jail; CVE unreachable this way |
| `va>0`, `msync sync=0`, `inval=0` | the invalidation path is reachable → round 4 is the trigger |
| round 4 panics / console resets | **unpatched**: device-pager double-insertion confirmed |
| round 4 returns 0 and survives | patched, or the fault did not re-enter the pager (try `madvise`/`mprotect` instead of `mlock`) |

## Exploitation sketch (if it triggers)

The double free is of a `struct vm_page` from `fakepg_zone` (fixed-size UMA).
A reallocated fake page's fields (`pindex`, `phys_addr`, `object`, `flags`) are
attacker-influenced only indirectly; the immediate primitive is a
`TAILQ_REMOVE` write through a stale `tqe_prev` during `dev_pager_dealloc`.
Next steps would be heap grooming of `fakepg_zone` and reclaim with a controlled
object.  Not attempted yet.
