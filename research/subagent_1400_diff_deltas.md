# 14.00 → 14.22 delta analysis: removed dsp `SYNCSTART` and the HID 32 KiB cap

**Scope:** static only. No hardware, no commits, no uploads. Nothing outside this
file was modified.

**Inputs**

| Image | Path | Identity |
|---|---|---|
| 14.00 | `dump/kernel_1400/kernel_1400.elf` | build root `J03984597`, Sep 9 2026, md5 `6b988775455a79e1a23c60da7676b134` |
| 14.22 | `dump/kernel.elf` | Oct 27 2026, md5 `d68c45f39851741129afefe4bae15189` |
| 14.22 (copy) | `dump/kernel_1422.elf` | byte-identical to `dump/kernel.elf` (same md5, verified) |

`dump/kernel.elf` and `dump/kernel_1422.elf` are the same file, so the "later"
image in the brief is the 14.22 build. Addresses below are unslid VAs;
`VA→file = VA − 0xffffffff80210000 + 0x10000` for the first segment.

**Confidence labels:** **[C]** confirmed at instruction/decompile level in these
images; **[H]** inference (runtime state, devfs policy, or exploitability).

**Headline:** the two deltas are not "generic hardening". Each is the removal of
a concrete kernel defect:

1. `0x8004501d` is **`SNDCTL_DSP_SYNCSTART`**, whose 14.00 handler
   `0xffffffff80a3e240` is FreeBSD's `dsp_oss_syncstart()`. That function is the
   subject of **CVE-2026-58091 / FreeBSD-SA-26:58.sound** ("potential
   use-after-free in dsp_oss_syncstart()"), fixed upstream in commit
   `62c4afcb4604` on 2026-08-24. 14.22 removes the ioctl and the function.
   It belongs to the OSS sound cdev (`d_name "aout"`, created 0600 root), **not**
   to any socket `pru_control` / `ifioctl` path.
2. The 32 KiB cap in `0xffffffff80b7bd30` is the fix for an **unbounded
   `copyin()` into a fixed 0x8000-byte kernel `.bss` buffer** in the HID
   control-transfer data stage. The copy length is a user-influenced 32-bit
   "wLength" field, not a constant. The only entry point is
   `ioctl(0x8018486c)` on `/dev/hid`, and that case is gated on `ucred` bit 62
   (`0xffffffff80810f20`), i.e. **privileged HID daemon / root only**.

---

## Summary

| # | 14.00 | 14.22 | What it is | WebContent reachable? | Class |
|---|---|---|---|---|---|
| A | ioctl `0x8004501d` → `0x80a3e240` | ioctl case deleted; `0x80a3e240` and its `"pcmsg"` wait string gone | OSS `SNDCTL_DSP_SYNCSTART` = `dsp_oss_syncstart()` on the sound cdev | **No** (device node is 0600 root:root; not a socket ioctl) | race UAF → kernel read/use of freed member, potential LPE **[H]** |
| B | `0x80b7bd30` no length cap | `0x80b7d400` adds `if (0x8000 < len) return 0x803b0001` | HID USB control-transfer data-stage `copyin` into `DAT_83dce568` (0x8000 B) | **No** (openable `/dev/hid`, but every relevant ioctl is cred-bit-62 gated) | linear `.bss` overflow, fully controlled bytes **[C for the overflow, H for exploitability]** |

---

# Delta A — removed interface ioctl `0x8004501d`

## A.1 Correction to the earlier "ifioctl / group 0x50" framing

`research/subagent_kernel_diff.md` §3b.5 described `0xffffffff80a3b080` as a
"network `ifioctl`-style dispatcher for `_IOC` group `0x50`", and
`research/subagent_ifioctl_audit.md` §11.3 correctly noted that its thunk is
referenced from a data table at `0xffffffff82781298`, not from any `struct
domain`. That table slot is now identified: it is the **`d_ioctl` slot of a
`struct cdevsw`**.

`0xffffffff82781260` is a `struct cdevsw` in this kernel's (FreeBSD-11 layout,
confirmed in `research/subagent_devfs_ioctl.md` §2). Dump of the object:

| cdevsw offset | VA | Value | Meaning |
|---|---|---|---|
| +0x00 | `0xffffffff82781260` | `0x0000000017122009` | `d_version` = `0x17122009` **[C]** (same constant written by `make_dev` users, e.g. `0xffffffff809a4fb0`) |
| +0x04 | `0xffffffff82781264` | `0` | `d_flags` |
| +0x08 | `0xffffffff82781268` | `0xffffffff8154b14f` | `d_name` = `"aout"` |
| +0x10 | `0xffffffff82781270` | `0xffffffff80474f78` → `0xffffffff80a3a270` | `d_open` |
| +0x18 | `0xffffffff82781278` | `0` | `d_fdopen` |
| +0x20 | `0xffffffff82781280` | `0xffffffff80474f80` → `0xffffffff80a3ac00` | `d_close` |
| +0x28 | `0xffffffff82781288` | `0xffffffff80468bc0` → `0xffffffff80a3b060` | `d_read` |
| +0x30 | `0xffffffff82781290` | `0xffffffff80468bc8` → `0xffffffff80a3b070` | `d_write` |
| **+0x38** | **`0xffffffff82781298`** | **`0xffffffff80474038` → `0xffffffff80a3b080`** | **`d_ioctl`** |
| +0x40 | `0xffffffff827812a0` | `0xffffffff8046f8f8` → `0xffffffff80a3ca50` | `d_poll` |

So `0xffffffff80a3b080` is `dsp_ioctl()` (Sony's OSS sound driver, device family
named `aout`), not an interface ioctl. The command set proves it
independently:

* `case 0xc004500a` is `SNDCTL_DSP_SETFRAGMENT`; its clamp block
  (`0xffffffff80a3be3x`–`0xffffffff80a3be7a`) limits the fragment size to
  `4..0x10`, the count to `>=2`, and rejects `count << size > 0x20000` before
  calling `0xffffffff80b324d0` — exactly OSS fragment math.
* The rate/format setters are `0xffffffff80a3b59c`/`0xffffffff80a3b5f9`
  (`0xffffffff80b310b0`, rate at `ch+0x20`) and
  `0xffffffff80a3bc99`/`0xffffffff80a3bcfe` (`0xffffffff80b31070`, format at
  `ch+0x24`). `sbspace`-style counters come from
  `0xffffffff80cf0e90/0ea0/0f60` (`return *(u32*)(p+0x6c)`, `+0x68`,
  `*(int*)(p+0x24) - *(int*)(p+0x38)`).
* `default: if (param_2 != 0x20005000)` is `SNDCTL_DSP_RESET`.
* The `'M'` (`0x4d`) branch is the OSS mixer: inline volume get/set
  (`0xffffffff80a3c864` → `0xffffffff80b318e0(ch, 1, left, right, ...)`) plus a
  fallback to `0xffffffff80c3dbe0` (`mixer_ioctl`) for the other mixer
  commands.
* Nearby strings: `"pcm play channel"` `0xffffffff814d99f2`,
  `"pcm record channel"` `0xffffffff814c4c20`, `"dsp_clone"`
  `0xffffffff814b9e49`, `"mixer"`, `"vchans"`.

FreeBSD ioctl encoding (`sys/sys/ioccom.h`: `IOC_IN = 0x80000000`,
`IOC_OUT = 0x40000000`, `size << 16`, `group << 8`, num) makes

```
SNDCTL_DSP_SYNCSTART = _IOW('P', 29, int) = 0x8004501d
SNDCTL_DSP_COOKEDMODE = _IOW('P', 30, int) = 0x8004501e
SNDCTL_DSP_SYNCGROUP  = _IOWR('P', 28, oss_syncgroup) = 0xc048501c  (Sony: 0x48-byte struct)
```

(`soundcard.h` stable/11 lines 1609/1610/1626.) The dispatcher compares the
**full 32-bit constant**, so a caller must pass these exact encodings.

## A.2 Where the case is, and where it went

14.00, switch-table constant at `0xffffffff80a3b658`:

```
80a3b63c  mov ecx, 0x8004500f
80a3b64a  mov ecx, 0x80045010
80a3b658  mov ecx, 0x8004501d      <-- removed in 14.22
80a3b66a  mov ecx, 0x8004501e
```

14.22, the same dispatch table at `0xffffffff80a3be10`:

```
80a3c3cc  mov ecx, 0x8004500f
80a3c5c0  mov ecx, 0x80045010
80a3c5d2  mov ecx, 0x8004501e      <-- 0x8004501d is absent
```

The 14.00 body of the case (`0xffffffff80a3c036`–`0xffffffff80a3c041`):

```
80a3c036  mov  rax, [rbp-0x48]     ; param_3 = ioctl data buffer
80a3c03a  mov  edi, [rax]          ; user-supplied 32-bit id
80a3c03c  call 0xffffffff80a3e240  ; handler
```

It is wrapped in the driver's usual lock/unlock pairs (`0xffffffff806cf300` /
`0xffffffff806cf8a0` on `[dev+0xa0]+0x18`, the same idiom as every other case
of this dispatcher) and returns the handler's value through `local_80`. In
14.22 the same command now falls to
`switchD_...caseD_c0045003` and returns `0x16` (EINVAL). **[C]**

## A.3 What `0x8004501d` did: `dsp_oss_syncstart()`

14.00 `0xffffffff80a3e240` (621 bytes) walks the global OSS sync-group list.
Struct layout reconstructed from the code:

* list head `DAT_ffffffff83dc0008` (SLIST of `pcmchan_syncgroup`)
* group: `+0x00 next`, `+0x08 members` (SLIST of `pcmchan_syncmember`), `+0x10 id` (int)
* sync-group mutex: the code locks/unlocks `&DAT_ffffffff83dc0028`
  (`0xffffffff80a3e261`, `0xffffffff80a3e452`), while `msleep` is passed
  `&DAT_ffffffff83dc0010` (`0xffffffff80a3e357`) — the same mutex object region
  (the explicit lock/unlock uses the word at +0x18). Upstream's advisory and
  fix confirm that this mutex is *dropped* across the `msleep`.
* member: `+0x00 next`, `+0x08` unused, `+0x10` `struct pcm_channel *`
* channel: lock at `ch+0xb8` (used as `[ch+0xb8]+0x18`), `ch->sm` at `ch+0xf8`,
  `ch->flags` at `ch+0x28`

The decompiled 14.00 body (abridged, addresses from `objdump`/Ghidra):

```c
FUN_80a3e240(int sg_id)
{
    mtx_lock(&snd_pcm_syncgroups_mtx);           /* 80a3e261 */
    for (sg = snd_pcm_syncgroups; sg; sg = sg->next) {
        if (sg->id != sg_id) continue;
        sm = sg->members;                        /* 80a3e295 */
        if (!sm) goto launch;
        retry = false;
        do {
            if (CHN_TRYLOCK(sm->ch)) {           /* 80a3e2d8, thunk 806cffa0 */
                for (t = sg->members; t && t != sm; t = t->next)
                    CHN_UNLOCK(t->ch);           /* 80a3e33b */
                timo = hz * 5 / 1000;  if (timo < 2) timo = 1;   /* 80a3e2e1 */
                r = msleep(sm, &snd_pcm_syncgroups_mtx,
                           0x104c /* upstream PRIBIO|PCATCH */, "pcmsg",
                           timo * DAT_83b603d0);  /* 80a3e374, thunk 80e2ebe0 */
                if (r == ERESTART || r == EINTR)   /* 80a3e37b/0x80a3e385 */
                    break;
                retry = true; r = 0;
            }
            sm = sm->next;                        /* 80a3e2b3  <-- UAF read */
        } while (sm);
        ...
    }
launch:
    while ((sm = sg->members)) {                  /* only if r == 0 */
        sg->members = sm->next;                   /* 80a3e3d8 */
        ch = sm->ch;                              /* 80a3e3dc */
        ch->sm = 0;                               /* 80a3e3e3 */
        chn_start(ch, 1);                         /* 80a3e3ef */
        ch->flags &= ~CHN_F_NOTRIGGER;            /* 80a3e3f4 */
        CHN_UNLOCK(ch);                           /* 80a3e40x */
        free(sm, type);                           /* 80a3e417 */
    }
    remove sg from list; free(sg);                 /* 80a3e425.. */
    mtx_unlock(&snd_pcm_syncgroups_mtx);
    free_unr(pcmsg_unrhdr, sg_id);                 /* 80a3e4a4, thunk 80c207a0 */
    return 0;
}
```

This is a line-for-line match of FreeBSD 11/12
`sys/dev/sound/pcm/dsp.c:dsp_oss_syncstart()` (including the `"pcmsg"`
`msleep` wait message, priority word `0x104c` = upstream `PRIBIO|PCATCH`, the
`M_DEVBUF` free and `free_unr(pcmsg_unrhdr, ...)`). The sibling
`SNDCTL_DSP_SYNCGROUP`
(`0xc048501c` → `0xffffffff80a3df10`, 802 bytes) is `dsp_oss_syncgroup()`: it
allocates 0x18-byte members with `FUN_ffffffff80e34bd0(0x18, ...)`, links them
into the group, sets `ch->flags |= 0x10` (`CHN_F_NOTRIGGER`) and `ch->sm = sm`
at `ch+0xf8`, and allocates/frees unrhdr ids with
`0xffffffff80c227e0`/`0xffffffff80c22cb0` on `DAT_ffffffff83c6e8e0`
(`pcmsg_unrhdr`).

## A.4 The defect (this is the actual bug, not a bounds check)

After `msleep` drops the sync-group mutex (`0xffffffff80a3e374`), another thread
may take the same mutex and free the sync group and every member (via a second
`SYNCSTART`, or `dsp_oss_syncgroup()`/`chn_syncdestroy()` on the same ids). On
wake, 14.00 resumes the inner `SLIST_FOREACH` **using the saved `sm` pointer**:

```
80a3e2b3  mov  r13, [r13]        ; sm = sm->next   (freed object read)
80a3e388  jne  0xffffffff80a3e2b3
80a3e2c3  mov  rax, [r13+0x10]   ; sm->ch           (freed object read)
80a3e2d8  call 0xffffffff806cffa0 ; CHN_TRYLOCK(sm->ch->lock)
```

The `sm` object is a 0x18-byte malloc-type allocation
(`FUN_ffffffff80e34bd0(0x18, ...)` in `dsp_oss_syncgroup`; upstream uses
`M_DEVBUF`). Reading
`sm->next`/`sm->ch` after free is a **use-after-free**; if the freed object is
reused with attacker-controlled bytes, `sm->ch` (`sm+0x10`) is an attacker
pointer which is then dereferenced (`[ch+0xb8]+0x18`) and later passed to
`chn_start(ch, 1)`.

Upstream confirms this exact defect and the fix:

* FreeBSD commit `62c4afcb460457bae055d756b24d5b5e5535903c`, 2026-08-24,
  "dsp: Fix a potential use-after-free in dsp_oss_syncstart()"
* `Security: FreeBSD-SA-26:58.sound`
* `Security: CVE-2026-58091`
* Reported by Hazley Samsudin (GovTech CSG); approved by `so`.
* The fix is: after `msleep`, **break out of the inner loop unconditionally**
  and restart the search, because "once the syncgroup lock is dropped, nothing
  prevents the syncgroup structure from being freed".

The 14.22 image does **not** contain the fixed `dsp_oss_syncstart`; it removes
the feature entry point instead:

* no `0x8004501d` case at `0xffffffff80a3be10` (A.2);
* the `"pcmsg"` string is **absent from the whole 14.22 image**
  (`grep -c pcmsg dump/kernel.elf` = 0; 14.00 has one occurrence at
  `0xffffffff81516b78`, referenced only at `0xffffffff80a3e363`, the `msleep`
  `wmesg`), while the rest of the sound driver (`"dsp_clone"`,
  `"pcm play channel"`, `"vchans"`) is still present;
* `SNDCTL_DSP_SYNCGROUP` survives in 14.22 (`0xffffffff80a3ec20`, 802 bytes,
  structurally identical to 14.00 `0xffffffff80a3df10`: same 0x18 malloc, same
  unrhdr alloc/free, same `CHN_F_NOTRIGGER` bit), i.e. Sony removed only the
  "start" half that contained the UAF.

So the delta is exactly CVE-2026-58091, mitigated by deleting the ioctl that
reaches it. **[C]**

## A.5 Reachability from WebContent

The dispatcher is **not** reachable through any socket `pru_control`/`ifioctl`
path. The only runtime call site is the devfs `d_ioctl` dispatch:

| Layer | Address | Note |
|---|---|---|
| `sys_ioctl` (syscall 54) | `0xffffffff806f59a0` | generic; builds a kernel buffer, does not pass the encoded size to the handler |
| generic dispatch | `0xffffffff806f5ba0` | `FIOASYNC`/`FIONBIO` pre-handling, `fget`, CFI check, `call fo_ioctl` |
| vnode `fo_ioctl` | `0xffffffff806a7860` | `fp->f_vnode → vnode+0x30 (cdev) → cdev+0xb8 (si_devsw) → devsw+0x38 (d_ioctl)`; `call` at `0xffffffff806a79da` |
| `d_ioctl` | `0xffffffff80a3b080` | 14.00 `dsp_ioctl` |

(Path verified in `research/subagent_devfs_ioctl.md` §1; the cdevsw dispatch is
`+0x38`, which is the `0xffffffff82781298` slot above. **[C]**)

The node itself is created by `dsp_clone`, `0xffffffff80a3e5f0`. At
`0xffffffff80a3e9a3` it loads the cdevsw and at `0xffffffff80a3e9ca` calls

```c
FUN_ffffffff808ea5d0(&DAT_ffffffff82781260,      /* cdevsw */
                     unit,                       /* minor */
                     0, 0, 0x180,                 /* uid=0, gid=0, mode=0600 */
                     "%s%d%s%d", name, unit, suffix, sub);
```

so the resulting `/dev/aout0`, `/dev/dsp0`, `/dev/dsp0.p`, `/dev/dsp0.vp`,
`/dev/dsp0.r`, `/dev/dsp0.vr`, `/dev/dspW0`, `/dev/dspcd0`, … nodes are
**root:root 0600**. (`name`/`suffix` come from the table at
`0xffffffff810ba628`; entries are `"aout"`, `"audio"`, `"dspW"`, `"dsp"`,
`"dsp"`, `"dsp"`, `"dsp"`, `"dspcd"` with suffixes `""`/`".p"`/`".vp"`/`".r"`/
`".vr"`. The `d_ioctl` case above is the one used by all of them.)

**Verdict: not reachable from the WebContent (uid 1) sandbox on the evidence
available.**

* `open()` on a 0600 root-owned devfs node by uid 1 fails `EACCES` unless a
  devfs ruleset remaps owner/mode for that path. The kernel-side `make_dev`
  mode is 0600 **[C]**; the jail's devfs rules are not in the image and are the
  one runtime unknown **[H]**.
* The observed WebContent devfs enumeration in
  `SANDBOX_MAP.md`/`research/hardware_results.md` only recorded
  `.`, `..`, `random`, `urandom`, `zero`, … (truncated), i.e. the standard
  nodes; `/dev/aout*`/`/dev/dsp*` were never observed. `libkernel_web.sprx`'s
  `/dev/...` string list also contains no `dsp`/`aout`/`mixer`. **[H]**
* Conditional path that would make it reachable: an inherited open fd on
  `/dev/aout*`/`/dev/dsp*` from a privileged parent (Chromium's audio service)
  passed into WebContent. There is no evidence of that in the artifacts here.
* This is a **devfs cdev ioctl**, so `ioctl(2)` on a socket of any domain
  (`AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE`) cannot reach it regardless of
  the command; the earlier `ifioctl` audit's "no group-0x50 handler on any
  domain" conclusion stands and is now explained.

## A.6 Exploitability class

* Class: **race-condition use-after-free in the kernel** (read of a freed
  0x18-byte `M_DEVBUF`-style object; then use of its `ch` pointer, which is
  attacker-controlled only if the freed slot is reallocated with controlled
  data).
* Requires: an open fd on a sound cdev (root/0600 by default), a sync group
  with at least one member, and contention on a member channel lock so the
  `msleep` path is taken; a second thread must free the group during the sleep.
* Impact if won: `CHN_TRYLOCK(*(ch+0xb8) + 0x18)` and later
  `chn_start(ch, 1)` → arbitrary kernel read/lock/call shape. Practical LPE
  requires a 0x18-byte `M_DEVBUF` spray and a reliable race; upstream treated it
  as a security UAF (SA-26:58 / CVE-2026-58091). **[H for exploitability, C for
  the bug]**
* Not a missing-bounds / linear-write bug.

## A.7 Hardware probe design (only if a devfs/rule path appears)

Because the only uncertainty is devfs visibility/mode, use passive probes first
and do **not** run the race on the user's console:

1. `getdents("/dev")` into a large buffer (the existing `getdents_dev` probe
   already opens `/dev`); dump the full dirent list, not `…`. Look for
   `aout*`, `dsp*`, `dspW*`, `audio*`.
2. `open("/dev/aout0", O_RDWR)` and `open("/dev/dsp0", O_RDWR)`; record fd and
   `errno`. `EACCES` (13) confirms the 0600 rule; `ENOENT` confirms the node is
   not in the jail's devfs view; `EPERM` would suggest a devfs/Capsicum gate.
3. `fstat`/`fcntl(F_GETFL)` on any inherited fd 0..15 to see whether an audio
   cdev fd was leaked across the browser→renderer boundary (the only plausible
   conditional path).
4. If (and only if) an fd opens: a *single-threaded* liveness probe is safe —
   `ioctl(fd, 0xc048501c, &group)` with `group.id = 0` then
   `ioctl(fd, 0x8004501d, &id)`. On 14.00 this returns 0 (`dsp_oss_syncstart`
   found the group and launched it); on 14.22 the same call returns `0x16`
   (EINVAL) because the case is gone. **Do not** run the two-thread contention
   scenario (the UAF) on the retail console.

---

# Delta B — 32 KiB cap before the HID control-transfer `copyin`

## B.1 The fix, instruction level

14.00 `0xffffffff80b7bd30` (235 bytes):

```
80b7bd30  push rbp
80b7bd3a  mov  eax, 0x803b0001
80b7bd3f  test rdx, rdx            ; param_3 (user buffer) == NULL ?
80b7bd42  je   ...bdb8
80b7bd44  mov  edi, [DAT_83dce560]
80b7bd4a  add  edi, -6             ; state in {3,4,5} ?
80b7bd4d  cmp  edi, -3
80b7bd50  jae  ...bd59
80b7bd59  mov  edi, [DAT_83dd6804] ; expected wLength
80b7bd5f  cmp  rcx, rdi            ; param_4 != wLength -> EINVAL
80b7bd62  jne  ...bdb8
80b7bd64  cmp  dword [DAT_83dce558], 0xf
80b7bd6b  mov  eax, 0x803b0013
80b7bd70  jne  ...bdb8
80b7bd77  cmp  [DAT_83dce54c], esi ; device id match
80b7bd7d  jne  ...bdb8
80b7bd8d  mov  rdi, r14            ; src = user pointer
80b7bd90  lea  rsi, [DAT_83dce568] ; dst = fixed kernel buffer
80b7bd97  mov  edx, ebx            ; len = param_4
80b7bd9c  call 0xffffffff8054fd80  ; copyin()
```

14.22 `0xffffffff80b7d400` inserts the cap before the equality check:

```
80b7d432  cmp  rcx, 0x8000
80b7d439  ja   0xffffffff80b7d427   ; return 0x803b0001
80b7d43b  mov  edi, [DAT_83dd6804]  ; then the old equality check
```

`0xffffffff8054fd80` is a `copyin` wrapper: it calls
`FUN_ffffffff80e435b0(curthread, "copyin", 0)` and
`FUN_ffffffff80460eb0(dst, src, len)` returning `0x803b0007` (EFAULT) on fault.
Therefore the copy direction is **user → kernel**, destination
**`DAT_ffffffff83dce568`**, length **`DAT_83dd6804`**. **[C]**

## B.2 Buffer size and 14.00 maximum length

The fixed destination is exactly **0x8000 bytes**:

* the next global used by the same state machine, `DAT_ffffffff83dd656c`
  (request length, written at `0xffffffff80b7b98c`/`0xffffffff80b7bcdd`/
  `0xffffffff80b7bdc3`), is at `0x83dce568 + 0x8004`;
* the sibling entry point `0xffffffff80b7b8c0` already enforces
  `1 <= len <= 0x8000` for report types 3..5 (`0xffffffff80b7b8d1..0x80b7b8ff`:
  `param_5 - 0x8001 < 0xffffffffffff8000 → error`) and `len == 0x100` for
  types < 3;
* 14.22's cap is 0x8000 (`cmp rcx,0x8000; ja error`).

In 14.00 the only check on the data-stage length is `param_4 == DAT_83dd6804`
(`0x80b7bd5f`). `DAT_83dd6804` is a 32-bit value taken from the copied report
payload, so the theoretical maximum is **0xffffffff**; practically it is
limited only by `copyin()` hitting an unmapped user page. The buffer is 0x8000
bytes, so up to ~4 GiB of attacker bytes can be written past its end (the first
0x8000 fill the buffer, the rest is a linear `.bss` overflow). **[C]**

## B.3 Why the length is user-controlled

`DAT_83dd6804` is written at `0xffffffff80b7d090` inside
`0xffffffff80b7ced0(wLength_source, offset)`:

```c
/* 0xffffffff80b7ced0, branch param_1 == 0 (state-2 output-report path) */
FUN_ffffffff80460c20(&_DAT_ffffffff83dd6574, 0x40);
_DAT_ffffffff83dd6574 = 0xf4;                 /* Sony HID report id / bmRequestType byte */
FUN_ffffffff80460ce0(&local_70, &DAT_ffffffff83dce568, 0x40);  /* copy 0x40 user bytes */
...
DAT_ffffffff83dd6804 = <u32 from local_70 area>;  /* 0x80b7d090 */
```

`DAT_83dce568` is the staging buffer that a previous user `copyin` filled
(`0x80b7b8c0` / `0x80b7bd30` itself); the 0x40-byte copy is the Sony HID
output-report header, whose fields become the USB control-request header and
`wLength`. That `0x80b7ced0(0, ...)` call is reached from state 2 in
`0xffffffff80b7c660` (`0x80b7c851` case 2, call at `0x80b7c893`), i.e. the
normal output-report state machine. So the value is report data supplied by the
caller, not a constant. **[C for the data flow; H for the exact field name in
Sony's HID protocol]**

## B.4 Reachability (this is the important part)

The sink chain is single-path and fully static:

```
/dev/hid d_ioctl 0xffffffff808a3dd0
  case 0x8018486c                (0x8018 = _IOW, size 0x18; group 'H', num 0x6c)
    -> 0xffffffff80c790d0        (tail-jmp, preserves rdi/rsi/rdx/rcx)
       -> 0xffffffff808e1900     (VID/PID check)
          -> 0xffffffff80b7bd30  (copyin sink)
```

Ghidra caller lists confirm each edge has exactly one caller:

* `0xffffffff80b7bd30`: only caller `0xffffffff808e1980` in `0xffffffff808e1900`
* `0xffffffff808e1900`: only caller `0xffffffff80c790fb` in `0xffffffff80c790d0`
* `0xffffffff80c790d0`: only caller `0xffffffff808a526b` in `0xffffffff808a3dd0`

The vendor/product filter is at `0xffffffff808e1900`:

```c
if (*(u16*)(dev+0x28) != 0x054c) return 0x803b0003;          /* Sony */
p = *(u16*)(dev+0x2a);
if (p != 0x0ed0 && p != 0x0fa3 && (p & 0xfffd) != 0x0ecc)     /* DualSense/DualShock */
    return 0x803b0003;
return 0x80b7bd30(pid, dev_id, user_buf, len);
```

The setup stage that produces the `wLength` is the sibling ioctl
`0x80184866` → `0xffffffff80c78f90` → `0xffffffff808e1610` →
`0xffffffff80b7b8c0` (same VID/PID filter; it already caps its own copyin at
0x8000 but does not bound the `wLength` word that later becomes
`DAT_83dd6804`).

### Device and gate

`/dev/hid` is a real cdev in this kernel:

* cdevsw at `0xffffffff82435630`:
  `d_version = 0x17122009`, `d_flags = 0x00080000`, `d_name = "hid"`
  (`0xffffffff814b3d72`), `d_open` → `0xffffffff808a3d30`, `d_close` →
  `0xffffffff808a3da0`, `d_read` → `0xffffffff808a3dc0` (`return 0`),
  `d_ioctl` → `0xffffffff808a3dd0` (thunk `0xffffffff80473f00`), `d_poll = 0`.
* created by `0xffffffff808a3d00`:

  ```c
  FUN_ffffffff808ea5d0(&DAT_ffffffff82435630, 0, 0, 0, 0x1b6, "hid");
  ```

  i.e. **uid 0, gid 0, mode 0666** (`0x1b6`). Unlike the sound node, an
  unprivileged process **can open** `/dev/hid`.

But every ioctl case that reaches the sound/HID helpers starts with:

```c
iVar3 = FUN_ffffffff80810f20(*(u64*)(td + 0x140));   /* td->td_ucred */
if (iVar3 == 0) goto LAB_ffffffff808a5191;           /* return 1 (EPERM) */
```

`0xffffffff80810f20` is the two-instruction predicate

```
80810f20  mov rax, [rdi+0x60]
80810f24  shr rax, 0x3e
80810f2c  and eax, 1
```

i.e. **bit 62 of `ucred+0x60`** — the same Sony privilege bit that gates
`PRIV_NET_*` and `jitshm_*` (`research/subagent_ifioctl_audit.md` §3.2). The
`/dev/hid` open handler `0xffffffff808a3d30` also reads it (and
`cred+0x68`-style flags) and passes the result to `0xffffffff80c72510`, but does
not deny open.

**Verdict: reachable only by a process with `ucred` bit 62 set (the privileged
HID daemon / root); not reachable from the WebContent uid-1 sandbox.** The
sandbox can open `/dev/hid` (0666) but `ioctl(0x80184866)` and
`ioctl(0x8018486c)` take the `uVar5 = 1` EPERM branch (`LAB_ffffffff808a5191`)
before reaching any of the 0x80b7… code. Prior measurements put WebContent's
cred bit 62 at 0 (`jitshm_create` denied EPERM), so this is a double barrier:
open succeeds, ioctl is refused.
**[C for the gate; H for the runtime bit value, though measured negative for
`jitshm`]**

A hypothetical privileged relay (a daemon doing the ioctl on behalf of
WebContent, with attacker data) would expose it; nothing in the artifacts
suggests such a relay.

## B.5 Exploitability class

If reached by a privilege-bit-62 process, it is a **kernel `.bss` linear
overflow with fully controlled bytes**:

* copy destination `0xffffffff83dce568`, size 0x8000, followed by the HID/USB
  state machine globals (`0xffffffff83dd656c` request length, the 0x223-byte
  request buffer at `0xffffffff83dd6574`, the USB descriptor copy at
  `0xffffffff83dd6808`, timeouts at `0xffffffff83dd67e0`, and further `.bss`);
* length up to `0xffffffff`, content arbitrary (`copyin` from the user pointer
  passed in the ioctl argument);
* `copyin` aborts on the first unmapped user page, so the practical overflow is
  bounded by the attacker's mapped buffer but can be far larger than 0x8000.

This is a strong memory-corruption primitive, but it is not a WebContent
primitive. **[C for the overflow; H for a specific exploitation route]**

## B.6 Hardware probe design

Passive only; do not send `len > 0x8000` on the retail console (that is the
corruption trigger):

1. `getdents("/dev")` and look for `hid` (world-writable node) in the jail's
   devfs view.
2. `open("/dev/hid", O_RDWR)`; expect success (mode 0666). Record fd.
3. `ioctl(fd, 0x80184866, &setup)` and `ioctl(fd, 0x8018486c, &data)` with a
   **zero-length / benign** 0x18-byte struct (`u32 id; u32 pad; u64 buf; u64 len`
   with `len = 0`). For uid 1 the expected handler result is `1` (the
   `LAB_ffffffff808a5191` EPERM branch from the cred-bit-62 gate; the syscall
   wrapper may surface it as the syscall return value or `EPERM`). Any other
   result (e.g. `0x803b0003` bad device, `0x803b0001` bad argument, or `0`)
   means the gate was bypassed and the path is live — stop and report, do not
   proceed.
4. Only a separately authorised privileged test process would exercise the
   setup/wLength path; that is out of scope for the WebContent jail and risks a
   kernel `.bss` overwrite, so it should not be run on the user's console.

---

# Build caveats

1. **The 14.00 dump is a pre-release build** (`J03984597`, Sep 9 2026); the
   user's retail console is `26.06-14.00.00.39`. Both findings are code-level
   and should be identical in retail 14.00 (same FreeBSD-11/12 sound and HID
   drivers), but the following are build/policy dependent and must be confirmed
   on retail:
   * whether the sound driver attaches and creates `/dev/aout*`/`/dev/dsp*`
     nodes, and the jail's devfs rules/mode for them;
   * whether `/dev/hid` is in the WebContent devfs view (it is 0666 in the
     image) and the runtime value of `ucred` bit 62.
2. The upstream CVE fix (`62c4afcb4604`, 2026-08-24) predates the 14.00 image
   date, but Sony's 14.00 branch visibly still contains the pre-fix FreeBSD
   11/12 implementation; the 14.22 branch removed the entry point. Do not
   assume retail 14.00 has the fix just because the calendar date is later.
3. Addresses will move in retail 14.00; use the byte/instruction signatures
   (`0x8004501d` switch constant; `cmp rcx,0x8000` before
   `DAT_83dd6804`; `"pcmsg"`; `"aout"` cdevsw; `"hid"` cdevsw) to relocate.

---

# Address appendix

| Item | 14.00 | 14.22 |
|---|---|---|
| `dsp_ioctl` (cdevsw `d_ioctl`) | `0xffffffff80a3b080` | `0xffffffff80a3be10` |
| `SNDCTL_DSP_SYNCSTART` constant in dispatch | `0xffffffff80a3b658` | absent |
| `SNDCTL_DSP_SYNCSTART` call | `0xffffffff80a3c03c` | absent |
| `dsp_oss_syncstart` | `0xffffffff80a3e240` | absent (`"pcmsg"` string gone) |
| `dsp_oss_syncgroup` | `0xffffffff80a3df10` | `0xffffffff80a3ec20` (same) |
| msleep in syncstart | `0xffffffff80a3e374` (`"pcmsg"` `0xffffffff81516b78`) | — |
| sound cdevsw | `0xffffffff82781260` (`d_name "aout"`, `0xffffffff8154b14f`) | same layout, code moved |
| sound `make_dev` | `0xffffffff80a3e9ca` (cdevsw load `0x80a3e9a3`), mode `0x180` (0600) | same |
| HID `d_ioctl` | `0xffffffff808a3dd0` | `0xffffffff808a3dd0` (unchanged) |
| HID cdevsw | `0xffffffff82435630`, `d_name "hid"` `0xffffffff814b3d72` | same |
| HID `make_dev` | `0xffffffff808a3d00`, mode `0x1b6` (0666) | same |
| HID ioctl cases | `0x80184866` (setup), `0x8018486c` (data) | same |
| cred-bit-62 predicate | `0xffffffff80810f20` | `0xffffffff80810f20` |
| USB data-stage sink | `0xffffffff80b7bd30` | `0xffffffff80b7d400` (+ `cmp rcx,0x8000` at `0xffffffff80b7d432`) |
| fixed buffer | `DAT_ffffffff83dce568`, 0x8000 B | same |
| user-influenced `wLength` | `DAT_ffffffff83dd6804`, store at `0xffffffff80b7d090` | same |
| `copyin` helper | `0xffffffff8054fd80` | `0xffffffff805500e0` |
