# WS5 — Obtaining a PS5 14.00 libkernel / kernel dump and symbols

**Status:** complete — 2026-11-29, revised after the 14.00 userspace dump
appeared in the working tree.  
**Target:** PS5 14.00 (`Neko.1400` WebKit), retail, User's Guide WebContent  
**Question:** can we obtain a 14.00 `libkernel_web` / kernel dump or the
`_umtx_op` wrapper offset, so that `UMTX_OP_SHM` can be classified and Phase 3
gets symbols?  
**Scope:** local research only. No code changes, no commits, no uploads.

---

## 0. Bottom line

> **UPDATE — the blocker is resolved locally.** During this research the
> working tree gained the 14.00 userspace dump, including
> `dump/libkernel_web.sprx` (561,388 B, SHA-256
> `fc11a12b2736ab85f724249f9c4aded86a92ee82dc8725542204609f1f4eafca`).
> Its syscall table gives the **full `_umtx_op` wrapper at RVA `0x1D740`**,
> with the `jb` errno path. The project already wires it
> (`14.00.js: lk_umtx_op = 0x1d740`; `boot.js: umtx_op_fn =
> libkernel_base + lk_umtx_op`). `payload.probe15/16` can now classify
> `UMTX_OP_SHM` with errno.
>
> The earlier arithmetic guess `0x1B0A0` was **wrong by `0x2CA0`**. The actual
> 13.60→14.00 delta is `+0x2C90`, not `+0x1F0`; this is exactly why the
> family-specific-delta warning matters.
>
> The public search is still valid: **no public** 14.00 libkernel dump was
> found. The local dump's provenance (hash, build ID, source) should be
> confirmed before it is relied on beyond this console.

1. **Local 14.00-labeled dump exists.** `dump/libkernel_web.sprx` is a real PS5
   ELF (`OS Specific (fe18)`, FreeBSD ABI 3), built at
   `W:/Build/J03984597/...`, with `libkernel_web.prx` strings. It is the module
   the WebContent exploit resolves. Companion files: `libkernel.sprx`,
   `libkernel_sys.sprx`, `libSceLibcInternal.sprx`, `libSceNKWebKit.sprx`.
2. **Confirmed 14.00 `_umtx_op` = `0x1D740`.** The bytes at RVA `0x1D740` are
   `48 c7 c0 c6 01 00 00 49 89 ca 0f 05 72 01 c3 ...` =
   `mov rax, 0x1c6; mov r10, rcx; syscall; jb +1; ret; lea rcx, ...; jmp rcx`.
   The `jb` skips the `ret` and enters the errno path. The generated
   `libkernel_web_stubs.js` has `454: 0x1d740`.
3. **The `0x1B0A0` guess is refuted.** It was derived from the `close` delta
   (`+0x1F0`), which does not hold across the stub table. The real 13.60
   wrapper `0x1AEB0` to 14.00 `0x1D740` delta is `+0x2C90`.
4. **The chunked data-page dump is no longer needed for `_umtx_op`.** It
   remains a valid fallback for other symbols, a different firmware, or an
   incomplete dump, but the immediate WS5 need is satisfied by the local file.
5. **Public 14.00 material is still kernel-only.** The public 14.00 kernel ELF
   (TakimuraRen) and SDK v0.45 kernel offsets do not contain libkernel; the
   official PUP is encrypted at Layer 1 (Titania); the 13.60 kernel dump is a
   baseline, not 14.00.

**Prominent result — actual `_umtx_op` RVAs:**

| Module / firmware | Symbol | RVA | Status |
|---|---|---:|---|
| `libkernel_web` 14.00 | `_umtx_op` full wrapper (syscall `0x1C6`) | **`0x1D740`** | **confirmed** from local `dump/libkernel_web.sprx`; bytes `48 c7 c0 c6 01 00 00 49 89 ca 0f 05 72 01 c3`; stub table `454: 0x1d740` |
| `libkernel_web` 14.00 | `close` (syscall 6) | **`0x1C500`** | confirmed same dump; matches `14.00.js` `lk_close`; cross-check for the table |
| `libkernel_web` 13.60 | `_umtx_op` wrapper | **`0x1AEB0`** | confirmed by public Relapse `syscall_map`; syscall 6 `close` = `0x1C310` matches the known 13.60 `lk_close` |
| `libkernel_web` 14.00 | `_umtx_op` (earlier guess) | ~~`0x1B0A0`~~ | **refuted**; actual `0x1D740` |
| 13.60 kernel | syscall 454 entry / dispatcher | **`0x265600` / `0x37EC40`** | confirmed by 13.60 sysent capture + public artifact |
| 13.60 kernel | `UMTX_OP_SHM` (25) stub / handler | **`0x2656C8` / `0x3835B0`** | confirmed 13.60 bytes; 14.10 calls return `-1` |
| 13.60 kernel | `UMTX_OP_ROBUST_LISTS` (26) stub / handler | **`0x2656D0` / `0x3837F0`** | confirmed 13.60 bytes; 14.10 calls return `-1` |

Confidence tags used below: **[M]** measured / directly verified; **[I]**
inferred from a measurement or a consistent public source; **[U]** unverified
claim or rumor.

---

## 0.1 Local 14.00 dump (present; provenance pending)

The `dump/` directory was empty when this research started. It was populated at
13:53–13:57 on 2026-11-29, while the research was in progress. Treat the files
as **local, gitignored, and not yet provenance-verified**; do not commit or
publish them.

| File | Size (B) | SHA-256 | Role |
|---|---:|---|---|
| `dump/libkernel_web.sprx` | 561,388 | `fc11a12b2736ab85f724249f9c4aded86a92ee82dc8725542204609f1f4eafca` | **WebContent libkernel**; source of `_umtx_op` |
| `dump/libkernel.sprx` | 563,784 | `36243b91cab1ea663c0f4e706e0416a99064a7d888f297874f5ad3ef0e51365d` | full libkernel variant |
| `dump/libkernel_sys.sprx` | 592,588 | `be789b24e0f1097b6aa83880ff9011bfcd05a4a13dab69f555ebba54979dffdb` | system libkernel variant |
| `dump/libSceLibcInternal.sprx` | 2,083,992 | `b8572573c08ef165a11c6c1f84b4af1877c5ccc4f1a358e6b91e556a3450a8c1` | libc |
| `dump/libSceNKWebKit.sprx` | 60,177,424 | `f577adb6bf7056843db9abef34bfd8c2694efa633e0d3f6bef42b90b6416cb29` | WebKit; source of `wk_*` |

All three libkernel files are `ELF 64-bit LSB x86-64, version 1 (FreeBSD)`,
`Type: OS Specific: (fe18)`, `ABI Version: 3`, no section headers, with build
paths under `W:/Build/J03984597/sys/internal/usermode/src/libkernel/...`.
`libkernel_web.sprx` also contains the string `libkernel_web.prx` and
`W:/Build/J03984597/sys/build/integration/orbis-build_0005c/phase0/libkernel/libkernel_web.prx`.

### Proof of the `_umtx_op` stub

File offset rule for this module is `file_off = RVA + 0x4000` (the same
convention as the 13.60 offsets file). Read at `0x1D740 + 0x4000`:

```text
00021740: 48 c7 c0 c6 01 00 00   mov rax, 0x1c6      ; syscall 454
          49 89 ca               mov r10, rcx
          0f 05                  syscall
          72 01                  jb  +1              ; negative -> errno path
          c3                     ret
          48 8d 0d f2 e0 ff ff   lea rcx, [rip-0x1f0e]
          ff e1                  jmp rcx
```

The `close` stub at `0x1C500` has the identical shape with `mov rax, 6`, which
cross-checks the table and the 14.00 `lk_close`.

`document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` was generated from
this dump and records:

```js
// Generated from dump/libkernel_web.sprx. Full syscall stubs:
// mov rax, <num>; mov r10, rcx; syscall; jb err; ret; ... errno path
454: 0x1d740,
```

The project wiring is already in place:

```js
// document/en/ps5/src/firmware/offsets/14.00.js
lk_umtx_op: 0x1d740, // full stub entry: mov rax,454; syscall; errno path

// document/en/ps5/src/native/boot.js
umtx_op_fn: impl.lk_umtx_op ? libkernel_base + impl.lk_umtx_op : 0,
```

`payload.probe15.js` calls `native_context.targets.umtx_op_fn` with
`[0, 25, 1, key, 0]` and then reads `__error`; `payload.probe16.js` uses a
`MAP_SHARED` key page. Either is now the correct SHM classifier.

### What this changes

- **WS5’s immediate goal is met:** a real 14.00 `_umtx_op` wrapper with errno is
  available offline and at runtime.
- **`UMTX_OP_SHM` can be classified:** run probe15/16 once on a cold boot; if
  the wrapper returns `-1` with a nonzero `errno`, the `-1` is no longer
  ambiguous. Given the 14.10 stub evidence, `EINVAL`/`EFAULT` is more likely
  than `EPERM`.
- **The chunked dumper is demoted** from “primary path” to “fallback / general
  symbol extractor”. Its XOM analysis is still correct and useful for other
  modules or firmware.
- **Provenance still matters:** confirm the local dump is the same 14.00 build
  as the console (build ID `J03984597`, hashes above). If the console’s
  `libkernel_web` differs, the RVA could shift.

---

## 1. What is actually public for 14.00

### 1.1 Public 14.00-era kernel ELF (not libkernel)

`TakimuraRen/ps5-firmware-disasm` (fork of the empty `pulpito-bc/disasm`)
publishes two ELF files and an annotated disassembly tree.

| Property | Value | Evidence |
|---|---|---|
| `kernel.elf` size | 47,651,880 bytes | GitHub API; downloaded |
| SHA-256 | `c2ee77967dfebe3b63d00670b3385ea7b3af264ebf2ff645fdb9ed4ec390b17d` | local `sha256sum` |
| ELF type | `ELF64`, `OSABI=FreeBSD`, `ET_EXEC`, x86-64, no sections | `readelf -h` |
| Entry | `0xffffffff8045a6c0` | `readelf -h` |
| Text `PT_LOAD` | `0xffffffff80210000`, file/mem `0xce0000`, `R E` | `readelf -l` |
| Rodata `PT_LOAD` | `0xffffffff80ef0000`, `0xda5000`, `R` | `readelf -l` |
| RW `PT_LOAD` | `0xffffffff81c95000`, file `0x12dcc28`, mem `0x23dd040`, `RW` | `readelf -l` |
| Relocations | 70,064 `R_X86_64_RELATIVE` | `readelf -d`, local parse |
| Strings | 263,571; PS5 build paths `W:/Build/J04018345/sys/...`; `sceSblAuthMgrAuthHeader`; `SCE_KERNEL_SYSTEM_HEAP_AREA` | `strings` |

This is a **genuine PS5 kernel ELF**, not a generic FreeBSD kernel: the Sony
build paths, `sceSblAuthMgr*`, `a53mm`, `dpfs2`, `m2bfs`, `pfs` strings, and the
PS5 text base are all present. Its text/data geometry matches the 14.00/14.10
SDK offsets exactly (`TEXT_BASE = DATA_BASE - 0x0CE0000`).

**Caveats [M/I]:**

- The exact firmware minor is **not** proven. The repo claims 14.00–14.20; the
  segment layout is consistent with 14.00 and 14.10. Treat it as a
  “14.00-era” kernel, not a byte-verified 14.00 image.
- The RW segment is only partially initialized in the file. `security_flags`
  at `DATA_BASE + 0x0DA4064` reads zero; candidate `sysent` rows are zero; the
  pointers the loader fills at runtime are absent. `allproc`/`rootvnode` live
  in BSS beyond file size. So this image is useful for **text/rodata**, not for
  runtime data structures such as `sysent`.
- Provenance is unverified. The repo is a fork of an empty repo, has one star
  and three commits, with a very large AI-style README. Analyze the binary
  offline only; do **not** execute anything from that repo.
- It contains **no libkernel code**. A kernel image cannot give the userland
  `_umtx_op` wrapper address.

### 1.2 Public 14.00 / 14.10 kernel offsets (SDK v0.45)

`ps5-payload-dev/sdk` v0.45 (2026-10-21) added 14.00/14.10 kernel offsets via
PR #77 by **flatz**. The PR comment says: *“I've confirmed 14.00 offsets and
they are fine.”* Values from `crt/kernel.c`:

```c
case 0x14000000:   // 14.00
case 0x14100000:   // 14.10
  KERNEL_ADDRESS_TEXT_BASE        = KERNEL_ADDRESS_DATA_BASE - 0x0CE0000;
  KERNEL_ADDRESS_ALLPROC          = KERNEL_ADDRESS_DATA_BASE + 0x28D9EA0;
  KERNEL_ADDRESS_SECURITY_FLAGS   = KERNEL_ADDRESS_DATA_BASE + 0x0DA4064;
  KERNEL_ADDRESS_ROOTVNODE        = KERNEL_ADDRESS_DATA_BASE + 0x315B510;
  KERNEL_ADDRESS_BUS_DATA_DEVICES = KERNEL_ADDRESS_DATA_BASE + 0x20A8878;
  KERNEL_OFFSET_VMSPACE_P_ROOT    = 0x1d0;
  KERNEL_OFFSET_VMSPACE_VM_PMAP   = 0x2e8;
```

These are **kernel** offsets, not libkernel. They are useful for Phase 3 and
for validating the public 14.00 kernel ELF, but they do not unblock
`_umtx_op`. They do prove that at least one researcher (flatz) had a 14.00
kernel image or equivalent data.

### 1.3 Public 13.60 kernel dump

The only public PS5 kernel dump is 13.60:

- `terrafirma2021/ps5-13.60-kernel-dump` (also mirrored as
  `danthespal/ps5-13.60-kernel-dump`).
- Decompressed size **103,546,880 bytes**; SHA-256
  `c3f745e25dc25ee7afef89eb418b295b6334bbefe8aa17e6886483c35d78cddd`.
- Text at `0xffffffff9e3f0000` (13,369,344 bytes), data at
  `0xffffffff9f0b0000` (90,177,536 bytes), 688 unmapped pages zeroed.
- The `ccclosed/ps5-1422-research` project dissected it to the syscall table:
  compat 677 entries, native 735; 677/677 entries cross-verified against an
  independent `sysent_raw.bin`.

This is a **kernel** dump, not libkernel, and it is 13.60, not 14.00. It is the
correct baseline for a 13.60→14.00 kernel text diff, and for the 13.60 umtx
handler analysis. It does not contain `libkernel_web`.

### 1.4 Public 13.60 libkernel_web offsets

`soniciso1/relapse/offsets/13.60.js` contains a full `syscall_map` for
`libkernel_web`, and `SYMBOLS.libkernel`. Key entries:

```js
// 13.60 libkernel_web syscall_map (excerpt)
0x006: 0x0001C310,   // close  -> matches the project's lk_close
0x014: 0x0001B860,   // getpid
0x1C6: 0x0001AEB0,   // _umtx_op  <-- the confirmed 13.60 wrapper RVA
```

The map is validated by the fact that syscall 6 maps to `0x1C310`, exactly the
project's known 13.60 `lk_close` (and `lk_close + 7` is the raw
`mov r10, rcx; syscall` stub). The same file also gives 13.60 libkernel data
anchors such as `__stack_chk_guard = 0x751D0` and `_thread_list = 0x6C218`.

### 1.5 Public 14.10 libkernel measurements (not a dump)

`jsrkamal2002/PS5-14.10-Research` (fork of ZigZagBoi1) has live 14.10
measurements:

- `docs/EXEC_ONLY_LIBKERNEL_14_10.md`: libkernel text is execute-only. The
  loader's `syscall_address = libkernel_base + 0xB57`; reading `sa-8` killed
  the process. Page 0 and page 1 of `libkernel_base` are unreadable.
- `docs/CONSOLE_FINDINGS_DEM9N101_2026-10-25.md`: from the game sandbox,
  `libkernel+0x2E10 = __error`, `libkernel+0x17EF0 =
  sceKernelAllocateDirectMemory`, `libkernel+0x17810 =
  sceKernelGetDirectMemorySize`.
- `docs/UMTX_454_EVIDENCE.md`: syscall **454** is `_umtx_op`; phase-1/2 probes
  that used 557 were wrong. 14.10 `UMTX_OP_SHM` (25) and
  `UMTX_OP_ROBUST_LISTS` (26) are **non-functional stubs** (return `-1`,
  no registration/fd mapping). CVE-2024-43102 is not exploitable on 14.10.
- `docs/PRIVATE_1360_UMTX_EXTRACTION_2026-10-21.md`: the 13.60 kernel
  `sysent` slot 454 is at RVA `0x265600`, jumping to dispatcher `0x37EC40`;
  op 25 stub/handler `0x2656C8`/`0x3835B0`; op 26 `0x2656D0`/`0x3837F0`.

No 14.10 libkernel image is published. The repo says explicitly: *“No 14.10
kernel image is available.”*

### 1.6 Public 14.00 PUP (encrypted)

A byte-verified 14.00 system PUP exists; it is **not** a dump.

| Field | Value |
|---|---|
| Size | 1,260,600,832 bytes |
| SHA-256 | `1eb4b18451e0f064fc23b5bd4c95cae7f6489f9ad1148b5dfb0d66452a108ebc` |
| Build date | `2026_0909` |
| BLS fingerprint at `0x24` | `0x4B2339D5` |
| Magic at `0x00` | `SLB2` |
| Source | Sony CDN / `MewX/ps5-official-firmware-list`; verified by `logicalpeyote777` |

The 14.10 PUP is 1,261,408,256 bytes,
SHA-256 `c17384946df6e5c85b2d72cbeee2057b165bf90279d9e2a86d527d0778cdaaf6`.
The 14.00 recovery PUP is 1,418,082,816 bytes,
SHA-256 `7ec8dd8a6f518370422844d2c9d670316774d3dc9d52d78a676a3452ff63c556`.

---

## 2. `_umtx_op`: what is known, what is not

### 2.1 Confirmed 13.60 offsets

The 13.60 `libkernel_web` syscall map gives the wrapper. The 13.60 kernel
sysent gives the handler. The 13.60 artifact gives the op table:

```text
syscall 454 (_umtx_op)
  sysent entry        RVA 0x265600
  dispatcher          RVA 0x37EC40   (13.60 text)
  op 5  mutex lock    stub 0x265628 -> 0x37FC90
  op 6  mutex unlock  stub 0x265630 -> 0x37FD70
  op 25 SHM           stub 0x2656C8 -> 0x3835B0
  op 26 robust lists  stub 0x2656D0 -> 0x3837F0
```

The 13.60 libkernel wrapper itself is at **`0x1AEB0`**. This is the address
that would set errno and make a failed SHM call classifiable. It is **not** the
14.00 address.

### 2.2 Confirmed 14.00 offset: `0x1D740`

The local 14.00 `libkernel_web.sprx` gives the wrapper directly. The stub at
RVA `0x1D740` is the full errno-setting wrapper:

```text
48 c7 c0 c6 01 00 00   mov rax, 0x1c6
49 89 ca               mov r10, rcx
0f 05                  syscall
72 01                  jb  +1
c3                     ret
48 8d 0d f2 e0 ff ff   lea rcx, [rip-0x1f0e]
ff e1                  jmp rcx
```

The generated table confirms `454: 0x1d740`; `14.00.js` already has
`lk_umtx_op: 0x1d740`, and `boot.js` derives
`umtx_op_fn = libkernel_base + lk_umtx_op`.

The earlier arithmetic guess `0x1B0A0` was **wrong**. The deltas are:

| Symbol | 13.60 | 14.00 | Delta |
|---|---:|---:|---:|
| `lk_close` | `0x1C310` | `0x1C500` | `+0x1F0` |
| `lk_notify` | `0x48B0` | `0x49A0` | `+0xF0` |
| `lk_errno` | `0xF7D0` | `0xF890` | `+0xC0` |
| `_umtx_op` | `0x1AEB0` | **`0x1D740`** | **`+0x2C90`** |

The `close`-based guess would have called the wrong address, off by `0x2CA0`.
This is the concrete counterexample to inheriting deltas across builds: the
stub table is not uniformly shifted. The local dump was necessary.

Validation is now cheap and safe: `payload.probe15.js` or
`payload.probe16.js` calls `native_context.targets.umtx_op_fn` with
`UMTX_OP_SHM` and then reads `__error`. A correct wrapper returns `0` for
`UMTX_OP_WAKE` and `-1` with a nonzero errno for SHM. No guessed address is
needed.

`0x1D740` is specific to **`libkernel_web.sprx`**. The companion
`libkernel.sprx` and `libkernel_sys.sprx` have different layouts; their bytes
at the same RVA are unrelated. The WebContent exploit resolves
`libkernel_web` via the NKWebKit `__error` GOT, so this is the correct module.

### 2.3 What 14.00 most likely does with SHM

14.10 evidence says the SHM sub-ops are stubs: the handler validates the
address (EFAULT for unmapped) but does not register, allocate a vm_object, or
map an fd; the sub-op field is ignored. 14.00 and 14.10 are the same kernel
branch (the SDK maps both to the same offsets), so 14.00 is very likely the
same. This is **[I]**, not measured on 14.00. If true, CVE-2024-43102 is dead
on 14.00 as well, and the `-1` from `UMTX_OP_SHM` is **not** a sandbox denial.

The 13.60 kernel artifact is the right place to confirm the stub shape offline:
the `op 25` handler at `0x3835B0` can be compared with the 14.00 kernel ELF’s
text after locating the 14.00 dispatcher.

---

## 3. Path A — provenance / holder confirmation (secondary now)

> The local dump in Section 0.1 already supplies `_umtx_op=0x1D740`. This path
> is now about **confirming** the build, not acquiring the file.

### 3.1 The local dump is now present; provenance is the open question

`14.00.js` line 1 says the offsets were verified against `dump/14.00
(Neko.1400)`. At the start of this research `dump/` was empty; during the
research it was populated with the files in Section 0.1. They are untracked and
gitignored (`dump/*`, with `!dump/.gitkeep`), so they are local-only and must
not be committed or published. (`config/` is not wholly ignored; only
`config/dns.conf` is.)

Git history still has no dump blob: `git rev-list --objects --all` contains only
the offsets/calibration JS; the largest blob is 511,333 B. The earlier 14.00
commit used `lk_errno=0x2E10`, `lk_close=0x450`, `lk_notify=0x1BF90` (a
different module/build); the current one uses `0xF890`/`0x1C500`/`0x49A0` and
now `lk_umtx_op=0x1D740`, which matches the local `libkernel_web.sprx` bytes.

So the remaining Path A task is **provenance**, not acquisition:

- confirm the local `libkernel_web.sprx` SHA-256/build ID is the same one used
  to produce the offsets and test on the console;
- confirm whether the console's WebContent module is byte-identical (the
  `J03984597` build path is a strong hint but not a console-side hash);
- keep the files local.

### 3.2 Who can confirm provenance

The local dump answers the immediate need; these contacts are for provenance
and for a second 14.00 variant.

| Person / repo | Why | What to ask |
|---|---|---|
| **timytookatimber** | Credited with 14.00 offset fixes and testing; the README says the 14.00 libkernel values differ from 14.10 | Confirm the local SHA-256/build ID; whether `_umtx_op=0x1D740` matches their measurement; any different 14.00 libkernel |
| **Andrew-dll** (repo owner) | Owns the offsets and the `dump/14.00` reference | Confirm the `dump/14.00` hash/source and whether the local files are that dump |
| **flatz** | PR #77 added 14.00/14.10 kernel offsets and says “I've confirmed 14.00 offsets” | The 14.00 kernel image or its source; whether a 14.00 libkernel was also available |
| **jsrkamal2002** | Has live 14.00 libkernel measurements (`p818`, `p973`) and 14.10 `__error` / module work | Whether their 14.00 `__error` / GOT RVAs agree with `0x1D740`; any 14.00 data dump |
| **TakimuraRen / pulpito-bc** | Published the 14.00-era kernel ELF | The original 14.00 image, build ID, and whether a libkernel was in the same package |
| **soniciso1** (Relapse) | Public 13.60 `syscall_map`; 14.00 private exploit claims | A 14.00 `syscall_map` / libkernel if one exists |

The `logicalpeyote777/ps5-14.00-jailbreak-research` paper states that “only one
contributor holding decrypted 14.00 binaries” was able to build the 14.00
offsets. That is consistent with the galberik `dump/14.00` reference and with
the local files; the remaining question is which exact build they are.

### 3.3 Concrete provenance-confirmation template

Ask for hashes and build IDs first, not binaries:

```text
Target: PS5 14.00 (Neko.1400), libkernel_web.
I have a local libkernel_web.sprx:
  size 561,388, SHA-256 fc11a12b2736ab85f724249f9c4aded86a92ee82dc8725542204609f1f4eafca
  build path W:/Build/J03984597/... , _umtx_op RVA 0x1D740.
Can you confirm this is the same 14.00 module used for the dump/14.00 offsets?
  1. SHA-256/size/build ID of your 14.00 libkernel_web.
  2. ELF PT_LOAD map (vaddr, filesz, memsz, flags) and the module base rule.
  3. `_umtx_op`, `lk_close`, `lk_errno`, `lk_notify` RVAs for cross-check.
  4. Whether your console's WebContent module is byte-identical.
No publication; local research only.
```

If they cannot share the binary, ask for the **dynsym entry of just
`_umtx_op`** (`st_value`, `st_size`, `st_info`) and the
`DT_HASH`/`DT_SYMTAB`/`DT_STRTAB` RVAs. That is enough to confirm the wrapper
and classify SHM.

---

## 4. Path B — public dumps / symbol tables (search results)

### 4.1 What was searched

- GitHub repository search: `PS5 14.00`, `PS5 libkernel`, `PS5 kernel dump`,
  `Neko.1400`, `ps5-14.00`, `libkernel.sprx`.
- GitHub API trees of the relevant repos (`ZigZagBoi1`, `jsrkamal2002`,
  `soniciso1/relapse`, `ps5-payload-dev/sdk`, `TakimuraRen`,
  `logicalpeyote777`, `bobrass`, `ccclosed`).
- Public code/offset files: Relapse 13.60, SDK v0.45/master, `wooluo`
  cross-firmware report, `terrafirma2021` dump.
- Web search: `Neko.1400 libkernel`, `PS5 14.00 kernel.bin`, `PS5 14.00
  libkernel_web`, `PS5 14.00 kernel offsets`.

### 4.2 What exists, and what it is

| Source | Firmware | Content | Verdict for WS5 |
|---|---|---|---|
| `soniciso1/relapse/offsets/13.60.js` | 13.60 | Full `syscall_map`, `SYMBOLS.libkernel`, kernel struct offsets | **Gold baseline**; `_umtx_op=0x1AEB0`, no 14.00 |
| `terrafirma2021/ps5-13.60-kernel-dump` | 13.60 | 103 MB live kernel text+data | Kernel baseline, no libkernel |
| `ZigZagBoi1/PS5-14.10-Research` / `jsrkamal2002` fork | 14.10 / 14.00 | Live measurements, XOM proof, 13.60 umtx artifact, PUP tools | **Best method source**; no 14.00 libkernel file |
| `ps5-payload-dev/sdk` v0.45 | 14.00/14.10 | Kernel offsets only | Useful for Phase 3, not `_umtx_op` |
| `TakimuraRen/ps5-firmware-disasm` | 14.00-era | 47.6 MB kernel ELF + annotated disasm | **Kernel text**, not libkernel; provenance unverified |
| `logicalpeyote777/ps5-14.00-jailbreak-research` | 14.00 | Verified PUP, xotext method, no decrypted kernel | Confirms the block; no binary |
| `ccclosed/ps5-1422-research` | 14.22 | PC-only PUP analysis, 13.60 kernel dissection | Confirms PC decryption impossible; no 14.x image |
| `bobrass/PS5-Firmware-14.00-Research` | 14.00 | CVE notes, sysctl kind swap | No dump / offsets |
| `timytookatimber` GitHub | — | No PS5 repos | Must ask privately |
| **local `dump/libkernel_web.sprx`** | **14.00** | **561,388 B ELF, build `J03984597`** | **Confirmed `_umtx_op=0x1D740`; local-only, not public** |

### 4.3 What does not exist publicly

- No public 14.00/14.10 `libkernel.sprx`, `libkernel_web.sprx`, or
  `libSceNKWebKit.sprx`.
- No public 14.00/14.10 `kernel.bin` plaintext, `ssd0.system` image, or
  full kernel dump.
- No **public** 14.00 `syscall_map` / `SYMBOLS.libkernel` / `_umtx_op` RVA.
  The **local** dump now provides `_umtx_op=0x1D740` (Section 0.1).
- No public 14.00 dynsym/strtab/hash table.
- No public 14.00 kernel exploit (see Section 9).

**Search limitation:** GitHub code search requires authentication; this
research used repository search, tree/contents APIs, and web search. A private
gist, Discord attachment, or a repo created after 2026-11-29 would not be
found. The absence is therefore strong but not absolute.

---

## 5. Path C — PUP extraction / decryption

### 5.1 Tools

| Tool | Where it runs | What it does | 14.00 support |
|---|---|---|---|
| `zecoxao/ps5-pup-decrypt-elf` | **On a jailbroken PS5** | Asks `/dev/pup_update0` (EncryptService) to verify/decrypt PUP entries; writes `.dec` | Works on the console's own/minor; 14.00 needs a 14.00-capable elevated console |
| `zecoxao/ps5-pup-unpacker` | PC | Unpacks a `.dec` PUP into components | Works on the `.dec`, not on the encrypted original |
| `deepkicks/TitaniaPy` | PC | BLS/PUP parser + known-key brute force | Hit the Layer 1 wall on 14.00/14.10 |

### 5.2 The layer structure

```text
Layer 0  PBKDF2-HMAC-SHA256 master key derivation        solved (public)
Layer 1  PUP container encryption (header + segments)    BLOCKED: key in Titania
Layer 2  PUP segment-level encryption                    blocked (depends on L1)
Layer 3  inner firmware encryption (EMC/EAP/etc.)        solved (static keys)
```

The Layer 1 key:

- lives in the **Titania security processor**;
- is used by `encsrv_decrypt_header()`;
- is reached through ioctl **`0xC0184402`** on `/dev/pup_update0`;
- is **universal** across consoles/firmware (it must decrypt every PUP);
- is **not** in the public bootrom/key dump.

The byte-level signature is visible at `0x400`: 16 bytes of identical
cleartext header, then immediately divergent ciphertext for 14.00 vs 14.10.

### 5.3 What a 13.60 console can and cannot do

`ZigZagBoi1`’s PUP14 package ran the SDK-built decrypt ELF on a **jailbroken
13.60** console against the **14.10** recovery PUP. It outer-decrypted both
entries, but:

- `kernel.bin` remains **opaque** (inner encryption), hash-matched to the
  decrypted segment but not plaintext kernel code;
- the run “does not yield a plaintext kernel image or a live kernel pointer”;
- the README says: *“Do not repeat the same 13.60 outer-decryption run
  expecting the inner `kernel.bin` protection to disappear.”*

The non-privileged `.dec` gets everything **except** `kernel.bin`,
`ssd0.system_b`, and `ssd0.system_ex_b`, which remain ~8.0 bits/byte entropy.
`libkernel_web` is a system module and is expected to live in the **encrypted
system partition**, not in the plaintext components **[I]**. So even a
successful outer decrypt of a 14.00 PUP would not hand over libkernel without
the elevated, same-minor system-partition decrypt.

### 5.4 Verdict

**Blocked without either:**

1. a **14.00 console with elevated privileges** (kernel R/W) to run the
   decrypt on its own PUP — which is the same thing as a 14.00 jailbreak and
   does not exist publicly; or
2. the **universal Layer 1 key** (plus the system-partition key), extracted
   from a **<=13.60** jailbroken console or the Titania security processor.

A 14.00 console cannot extract the key that unlocks its own firmware. A 13.60
console can outer-decrypt a 14.10 PUP but not its kernel/system.

**This path is moot for the current need:** the local dump in Section 0.1
already supplies `libkernel_web` and `_umtx_op=0x1D740`. Keep the PUP material
as background for other modules/firmware, or if the local dump's provenance
fails.

**Risk:** running decrypt payloads against a PUP or `/dev/pup_update0` can
corrupt firmware if the ABI is wrong. Use a test console only, and never a
retail daily driver.

---

## 6. Path D — hardware NAND / SPI dump

### 6.1 SPI serial flash

- Device: **Winbond W25Q16JVNIM**, ~2 MB, 150 mil.
- Dump method: SOIC-8 clip + Raspberry Pi / CH341 / Teensy, or desolder.
- Contents: EMC/boot firmware and board data, not the UFS system partition.
- **Does not contain libkernel.** `psdevwiki` `Serial_Flash` and `EMC` pages;
  `andy-man/ps5-wee-tools` works with sflash dumps.

### 6.2 NAND / UFS

`symbrkrs/ps5-uart` is the current public stack:

- A Raspberry Pi Pico bridges the host to the console’s UARTs and drives reset.
- `tool.py` speaks to the EMC/syscon; `uart_client.py` speaks to the EFC/EAP
  shell.
- `titania/` reads a NAND capture offline and decodes scrambler, LDPC, FTL,
  and namespaces to **FTL plaintext**.
- It can also use the board’s Gigabit Ethernet for faster capture.

But the README is explicit about the limit:

> “**The user payload is ciphertext.** `extract` hands back the plaintext the
> FTL would hand the host, and main user data is AES-encrypted *above* that
> layer. … anything readable needs console keys, which are entirely outside
> this tool.”

Group-2 firmware images are AES-encrypted too. The repository deliberately
does not carry the methods to extract boot ROMs or security-block keys.

### 6.3 Verdict

- **SPI:** not relevant; 2 MB boot flash.
- **NAND:** gives encrypted UFS/system data. `libkernel_web` is in the system
  partition, encrypted above the FTL. You would also need the storage keys
  from the security block, a separate and harder problem.
- **Prerequisites:** open the console, solder/UART wiring, Pico, capture time,
  and a second console for risk. High effort, high risk, low probability for
  libkernel.
- **Do not recommend** for WS5 unless the goal expands to full storage
  decryption/key extraction.

---

## 7. Path E — a second jailbroken PS5 with payload dumpers

### 7.1 What a second console can do

Public kernel jailbreaks top out at **13.60** (Relapse + Byepervisor). A
13.60 console can run ELF payloads and dump its own kernel/libkernel.

| Tool | Purpose | Firmware |
|---|---|---|
| `ps5-payload-dev/elfldr` | ELF loader on port 9021; bootstraps via ptrace into `SceRedisServer` | Jailbroken PS5 (<=13.60 in practice) |
| `ps5-payload-dev/sdk` | Payload SDK; `kernel_copyout`, `kernel_get_base`, etc. | 14.00 offsets exist, but needs kernel R/W |
| `ramalhoboss/ps5-memory-dumper` | Desktop/CLI process + kernel memory dump over `ps5debug-NG`; ELF export for Ghidra/IDA | Jailbroken PS5 |
| `tidewell/relapse-offset-dumper` | Kernel offsets + raw kernel regions; writes `/data/relapse_dump/` | 7.x–13.x; refs 11.20/11.60 |
| `Wigglez-sudo/ps5dump-12xx` | Kernel + hypervisor dumper to USB | 12.00–12.70 |
| `Gl0ttis/ps5-13.20-kernel-dumper` | Live kernel capture to host with SHA-256/checkpointing | 13.20 |
| `ZigZag` `tools/v1360-dumper` | 13.60 kernel text/data collector + receiver | 13.60 |

### 7.2 Why it does not directly solve 14.00

- The public jailbreak ceiling is 13.60. A second console on 13.60 can dump
  **13.60** kernel/libkernel, not 14.00.
- A console on **14.00** cannot run `elfldr` or a kernel payload: there is no
  public 14.00 kernel exploit. The WebKit exploit gives uid 1 inside
  WebContent, not kernel R/W.
- A 13.60 console cannot decrypt a 14.00 PUP’s system partition; the decrypt
  path requires the same firmware minor (or an elevated authid on a 14.00
  console).

### 7.3 What it is good for

- A **13.60 baseline** for kernel/libkernel diffing.
- Validating the 14.00 kernel ELF (text signatures, sysent shape, umtx
  dispatcher style).
- Extracting the **universal PUP Layer 1 key** from a <=13.60 console (the
  community’s open call), which would unlock 14.00 PUP decryption on PC — but
  even then the system partition/inner kernel layer may remain.
- Testing dumper tooling and the `sys 674` VM-map technique in a less
  restrictive game sandbox.

**Verdict:** useful as a **baseline/key-extraction** path, not as a direct
14.00 libkernel source. If a 13.60 test console is available, it is worth
running the PUP key extraction and the 13.60 libkernel dump; do not expect a
14.00 file from it.

---

## 8. Path F — chunked userland data-page dump (fallback; no longer needed for `_umtx_op`)

> **Status change:** the local dump in Section 0.1 resolves the immediate WS5
> need. This section is retained because the method is still the correct
> fallback if the dump is incomplete, if a different firmware/module is needed,
> or if a symbol is absent from the dumped module. The XOM analysis is
> independent of the dump and remains valid.

### 8.1 The core constraint: text is XOM, data is readable

The public 14.00/14.10 research is unambiguous:

- **14.10 libkernel:** `syscall_address = libkernel_base + 0xB57`; reading
  `sa-8` killed the process; page 0 and page 1 of `libkernel_base` are
  unreadable. The mechanism is execute-only via PKU/PKRU (x86-64 has no
  read-disable bit).
- **14.00 WebKit/WebProcess:** the page at the base is execute-only; a read
  attempt kills WebProcess with SIGBUS, not a catchable JS exception. The
  `.rodata` above the text boundary is readable; the first execute-only page
  marks the top of `.text` (`p818`, 16/16 ASLR slides, distance
  `0x7F00000`).
- **13.60/14.00 libkernel data anchors:** `__stack_chk_guard` and
  `_thread_list` are data; the stack contains readable return addresses into
  text (the `xotext` method).

The project’s `find_libkernel_symbol(base, name)` starts with:

```js
const eh = read_memory(base, 0x40, 'ELF_HDR');
```

On 14.00, `base` is the first page of the text segment. That read is expected
to **SIGBUS and kill WebContent**, not merely OOM. The Phase 1 note that “data
pages are readable even when text is XOM” is true for data pages, but the ELF
header is **not** a data page — it sits in the text segment. This explains why
`payload.probe8.js` produced no `LK_STUB` beacon: the read at
`base + lk_close` is a text read, not a data read.

`find_libkernel_symbol` remains **unused**, and `globalThis.LIBKERNEL_UMTX` is
never assigned, so `payload.probe9.js` always falls back to the raw stub. The
parser is 90% of the right algorithm, but it is fed the wrong base and is not
wired. The wired path is now `payload.probe15.js`, which uses
`targets.umtx_op_fn = libkernel_base + 0x1D740`; the chunked parser is only
needed for symbols that are not in the local dump.

### 8.2 Revised dump design

Do **not** read `base`. Read the readable data/rodata segment and reconstruct
the dynamic symbol table offline.

```text
Step 1  Locate libkernel_web's data/rodata segments.
        Preferred: Sony syscall 674 (VM map) -> region list with prot/name.
        Fallback: sceKernelGetModuleInfoFromAddr(libkernel code ptr), or
                  the NKWebKit GOT / module info path.
        Never: read libkernel base or any page below the first readable page.

Step 2  Find the ELF dynamic array in the readable data.
        Scan for a run of Elf64_Dyn entries with tags
        DT_HASH(4), DT_STRTAB(5), DT_SYMTAB(6), DT_STRSZ(10), DT_SYMENT(11),
        terminated by DT_NULL(0). The array is small (often < 1 KB).

Step 3  Read the hash head and tables.
        SysV: nbucket, nchain, bucket[nbucket], chain[nchain] (4 bytes each).
        GNU:  nbuckets, symoffset, bloom_size, bloom[], buckets[], chain[].

Step 4  Read .dynsym (nchain * 24 bytes) and .dynstr (strsz bytes),
        in 0x10000-byte chunks if the read path allows, else 0x100.

Step 5  Offline: for each Elf64_Sym, if st_name resolves to "_umtx_op",
        record st_value (the wrapper RVA) and st_size.

Step 6  Call base + st_value with UMTX_OP_WAKE (16) as a control, then
        UMTX_OP_SHM (25), and read __error. A correct wrapper returns 0 for
        wake and a nonzero errno for the failed SHM call.
```

### 8.3 How to get the data segment without reading XOM

The strongest public method is **Sony syscall 674** (VM map), used by
`jsrkamal2002` probe 589 in the game sandbox:

- `sys 674(buf, stride, max_records, countp, flags)` returns a region list
  with start/end/prot/name.
- It finds the region containing a known libkernel code pointer
  (`syscall.pipe.fn_addr`), computes `lk_base`, then finds the next `prot=3`
  region after the text as the data segment.
- `dynlib_get_info(593)` did **not** return libkernel for handles 0–50 on
  14.10; `sys 674` did.

**Unknown:** whether sys 674 is reachable from the **WebContent** sandbox.
Phase 1 did not probe it. It is a Sony syscall, not a `KERN_PROC_*` sysctl, so
it is plausible but not confirmed. This is the single most important probe to
run next.

Alternative module-info paths:

- `sceKernelGetModuleInfoFromAddr(libkernel_text_ptr, &info)` is used by the
  14.10 Lua loader; it returns a module info structure with the base at
  `+0x160`. If the WebContent process can call it (via the NKWebKit GOT or a
  known libkernel RVA), it gives the segment layout without a VM-map syscall.
- `sceKernelGetModuleListInternal` / `sceKernelGetModuleInfo` are currently
  blocked through `dlsym`, but the raw libkernel functions may still be
  callable if their RVAs are known (13.60/14.00 delta or public dump).

### 8.4 If sys 674 and module info are both blocked

Use the **data-return-address / data-word** method from the 14.00 `xotext`
research:

- Read the readable stack (or a controlled buffer that receives a return
  address) and find return addresses into libkernel text. The stack is data
  and readable; the text itself is not.
- Use **two distinct return addresses** in one dump to measure the 14.00 delta
  locally, rather than inheriting a 12.xx/13.60 delta.
- `__stack_chk_guard` (`libkernel_web + 0x751D0` on 13.60) is a data word
  copied into many frames; it is a common false positive. Do not treat it as a
  return address.
- Once the data segment is found, scan for the ASCII string `_umtx_op` in
  `.dynstr` and for the surrounding `Elf64_Sym` array. A dynsym entry only
  needs `st_name` to point into the dynstr range and `st_value` to be in the
  text range.

### 8.5 Run and data budget

`read_memory` allows up to **0x10000** bytes per call (`boot.js:53`). The
stage read test uses `READ_CHUNK_SIZE = 0x100`; if that succeeds,
`read_chunk_size = 0x100`, else 16 (`boot.js:12, 414-425`). The CSS read path
has been observed to handle large buffers in the Lua loader (`read_buffer` of
1 MB), but the WebContent stage is memory-tight.

Approximate dynamic-table sizes:

| Table | Formula | Typical |
|---|---|---:|
| `.dynamic` | `n * 16` | 0.3–2 KB |
| SysV hash | `8 + 4*(nbucket+nchain)` | 8–20 KB |
| `.dynsym` | `nchain * 24` | 24–72 KB |
| `.dynstr` | `DT_STRSZ` | 10–30 KB |
| Total | | **~50–120 KB** |

At 64 KB per run, that is a handful of runs (roughly **2–6**) plus the
segment-location run. At the 0x100 fallback, it is **200–500 runs**, which is
slow but still automatable (one cold boot per run, beacon hex to `host.log`).
Prefer 0x10000; if the stage OOMs, fall back to 0x1000 or 0x100 and split.

State across runs: libkernel base is ASLR-randomized per boot, but the file
contents and RVAs are stable. Record **RVAs**, not absolute addresses. Use
`host.log` beacons as the durable store, or `localStorage` within one
WebContent process (Guide reloads reuse the process, but cold boots do not).
Recompute `base` each run from `resolve_kernel()`.

### 8.6 Risks and failure modes

| Risk | Effect | Mitigation |
|---|---|---|
| Read of `base`/text | SIGBUS, WebProcess death | Never read below the first readable data page; use sys 674/module info |
| Wrong data-segment guess | SIGBUS or garbage | Bracket with `TRY`/`RD` beacons; one guess per cold boot |
| OOM in stage boot | no probe output | one-call harness; small chunks; no full-table allocation |
| Beacon truncation | lost bytes | fixed-size hex chunks with index/hash; flush after each chunk |
| ASLR per boot | addresses change | store RVAs; re-add `base` each run |
| sys 674 blocked | no segment list | module-info path, or stack/data anchors |
| 0x100 fallback | 100s of runs | accept, or reduce table to dynsym only |

### 8.7 Expected positive signal

A `DYNSYM` beacon containing a valid 24-byte `Elf64_Sym` whose `st_name`
resolves to `_umtx_op`, with `st_value` in the libkernel mapping range. Against
the local 14.00 dump the known answer is **`st_value = 0x1D740`**; a dumper that
returns a different value has a parsing or segment-location bug.

Then:

```text
POC_RESULT tag=umtx_wake_full  ret=0
POC_RESULT tag=umtx_shm_full   ret=-1
POC_ERRNO  value=EINVAL or EPERM
```

If errno is `EINVAL`, the SHM path is a stub/argument issue; if `EPERM`, the
sandbox denies it; if `ENOSYS`, the op is absent. That single classification
is the WS5 exit criterion.

### 8.8 Feasibility judgement

**Feasible, but no longer on the critical path.** The local dump already gives
`0x1D740`; use this method only if the dump is incomplete, a different
firmware/module is needed, or a symbol is missing. The data pages are readable
and the dynamic symbol table is small. The blocker is **locating the data
segment**, not reading it. If sys 674 or module info is reachable from
WebContent, this is a handful of runs. If not, the stack/data-anchor method is
a slower, crash-prone fallback but still possible.

---

## 9. Path G — public 14.00 kernel exploit / CVE status

### 9.1 Exploit status (as of 2026-11-29)

| Claim | Status | Source |
|---|---|---|
| Public 14.00 kernel exploit | **None** | `PS5-FW-14.10-Jailbreak-Status-Report.md`; `PS5-14.10-Research`; `logicalpeyote` |
| Relapse (`aio_multi_wait` UaF) | 7.00–13.60; **patched in 14.00** | Relapse README; status report |
| Prolapse (AIO) | **Dead on 14.00/14.10** — author says the AIO memory cannot be corrupted | `logicalpeyote` paper; onejailbreak |
| Byepervisor-Reborn (S3 HV bug) | 6.xx–13.60; “could work on 14.00 with modifications,” unverified; unreachable without a 14.00 kernel exploit | status report; repo |
| Private 14.00 kernel exploits | Rumored (Sonic-Iso), no public artifact | status report; social posts |
| Public 14.00 offsets | **Kernel only** (SDK v0.45, flatz); no libkernel | PR #77 |
| Public 14.00 kernel dump | **Kernel ELF only** (TakimuraRen, provenance unverified); no libkernel | repo |
| Public 14.00 libkernel | **None** | this research |

### 9.2 CVEs relevant to the confirmed surfaces

| CVE / issue | Surface | 14.00 status | Note |
|---|---|---|---|
| CVE-2024-43102 (`umtx` SHM race) | `_umtx_op` op 25 | **Likely dead** — 14.10 SHM is a stub; 14.00 likely same | Confirm with a 14.00 kernel/libkernel dump |
| CVE-2026-43720 (Canvas2D UAF) | WebKit | Vulnerable per `logicalpeyote` | Userland, not kernel |
| CVE-2026-101308 (sound(4) `sndbuf_resize` UAF) | audio mmap | Claimed vulnerable | Not reachable from WebContent in Phase 1 |
| CVE-2026-58087 (`semctl` 15-bit wrap) | SysV sem | Claimed vulnerable | Syscall 510; not probed |
| CVE-2026-7270 (execve slab overflow) | execve | Claimed vulnerable | Not reachable from sandbox |
| CVE-2019-5607 (SCM_RIGHTS refcount) | Unix sockets | Binary-verified on 14.10 | A lead, not a dump |

None of these provide a libkernel dump. They are Phase 2 candidate leads, not
WS5 solutions.

---

## 10. Recommendations, ranked

### 10.1 Do first (days)

1. **Run `payload.probe15.js` or `payload.probe16.js` on a cold boot.**
   `14.00.js` now has `lk_umtx_op = 0x1d740`; `boot.js` derives
   `umtx_op_fn = libkernel_base + lk_umtx_op`. Probe15 does
   `_umtx_op(0, 25, 1, key, 0)` then `__error`; probe16 first maps a
   `MAP_SHARED` key page, which is the better SHM ABI. Record
   `POC_RESULT`, `POC_ERRNO`, and `VERDICT`.
2. **Confirm the local dump's provenance.** Send the template in Section 3.3
   to timytookatimber / Andrew-dll: SHA-256, build ID, and whether the
   console's `libkernel_web` is byte-identical. The RVA `0x1D740` is only as
   good as the module match.
3. **Classify SHM.** If the full wrapper returns `-1` with a nonzero errno,
   record whether it is `EINVAL`/`EFAULT` (stub/argument) or `EPERM` (sandbox).
   If it returns `0` or an fd, reassess CVE-2024-43102 immediately.
4. **Probe sys 674 only if more symbols are needed.** It is no longer required
   for `_utmx_op`; it is still useful for other modules and for a general
   symbol extractor.

### 10.2 Do second (weeks)

5. **Validate the public 14.00 kernel ELF and diff it with 13.60.** Confirm its
   build ID/version; locate the 14.00 `_umtx_op` dispatcher and op 25 handler
   by matching the 13.60 `0x37EC40`/`0x3835B0` code shape. This can classify
   SHM at the kernel side and gives Phase 3 text symbols.
6. **Keep the chunked dumper as a fallback.** If the local dump is incomplete,
   a different firmware/module is needed, or a symbol is missing, use the
   data-segment method in Section 8. Do not read `base`/text.
7. **If sys 674/module info is blocked, use the stack/data-anchor method.**
   Read the readable stack or a controlled buffer for return addresses; use
   two distinct returns to measure the 14.00 delta; then scan `.dynstr` for
   `_umtx_op`. One crash per wrong guess; use a cold boot and TRY/RD beacons.

### 10.3 Do only with hardware (low priority)

8. **13.60 jailbroken console:** dump its kernel/libkernel for a baseline; run
   the PUP Layer 1 key extraction if the community ask is still open. Do not
   expect a 14.00 libkernel.
9. **PUP/NAND hardware:** only if the project expands to full storage key
   extraction. High effort, high risk, not justified for `_umtx_op`.

### 10.4 Do not

- Do not read `libkernel_base` or `base + lk_close` on 14.00; it is XOM and
  kills WebContent. `probe8`/`probe9` are superseded by `probe15`/`probe16`.
- **`0x1B0A0` is refuted**; do not call it. Use `0x1D740`.
- Do not assume the local dump is the console's exact build without a
  hash/build-ID check.
- Do not run PUP decrypt payloads against a retail daily-driver console.
- Do not execute binaries from unverified repos; analyze them offline only.

---

## 11. Concrete probe plan (next cold boots)

| # | Probe | Call | Expected positive | Interpretation |
|---:|---|---|---|---|
| 1 | `umtx_shm_full_probe15` | `probe15`: `_umtx_op(0,25,1,key,0)` then `__error` | `ret=-1`, `errno!=0`; or `ret>=0` | **First run.** Classify SHM with the full wrapper |
| 2 | `umtx_shm_shared_probe16` | `probe16`: `mmap(MAP_SHARED)` key page, then `_umtx_op(0,25,1,fixed,0)` | same as #1 | Better SHM ABI; use if #1 returns EFAULT |
| 3 | `umtx_wake_control` | `_umtx_op(0,16,1,0,0)` via the wrapper | `ret=0` | Proves the wrapper and errno path are correct |
| 4 | `sys674_vm_map` (optional) | `syscall(674, buf, 0x48, 400, countp, 0x40000000)` | `ret=0`, `countp>0`, region list | Only if more symbols/modules are needed |
| 5 | `dynlib_info_593` (optional) | `syscall(593, handle, &info, &size)` for handles 0–50 | a libkernel entry with base/size | Optional module-info path |
| 6 | `dynstr_scan` (fallback) | read 0x10000 at a candidate data base, search `_umtx_op` | ASCII hit | Only if the dump is incomplete |

Run one probe per cold boot. Record `BOOT`, `VERDICT`, `POC_RESULT`,
`POC_OUT`, `POC_ERRNO`, and any `DYNSYM`/`LK_STUB` beacon. If a probe kills
WebContent, that is a result: the address was XOM/unmapped, not a sandbox
denial. The expected `_umtx_op` RVA for any offline validation is **`0x1D740`**.

---

## 12. Source index

### Local

| File | Use |
|---|---|
| `PHASE1_REPORT.md` | sandbox map; `UMTX_OP_SHM=-1`, errno unavailable |
| `PHASE2_PLAN.md` | WS5 scope |
| `SANDBOX_MAP.md` | probe history; raw stub bypasses errno |
| `KERNEL_ROADMAP.md` | Phase 2/3 context |
| `dump/libkernel_web.sprx` | **14.00 WebContent libkernel; `_umtx_op=0x1D740`** |
| `dump/libkernel.sprx`, `dump/libkernel_sys.sprx` | companion libkernel variants (different layouts) |
| `dump/libSceLibcInternal.sprx`, `dump/libSceNKWebKit.sprx` | libc / WebKit |
| `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` | generated full syscall stub table; `454: 0x1d740` |
| `document/en/ps5/src/firmware/offsets/14.00.js` | `lk_umtx_op: 0x1d740`; `lk_*` anchors |
| `document/en/ps5/src/native/boot.js` | `umtx_op_fn = libkernel_base + lk_umtx_op`; `read_memory` limit; `find_libkernel_symbol` |
| `document/en/ps5/src/poc/payload.probe15.js` | full `_umtx_op` + `__error` |
| `document/en/ps5/src/poc/payload.probe16.js` | `MAP_SHARED` SHM probe |
| `document/en/ps5/src/poc/payload.probe8.js` | old XOM stub-read attempt (superseded) |
| `document/en/ps5/src/poc/payload.probe9.js` | old full-wrapper placeholder (superseded by probe15) |
| `host.log` | no `LK_STUB` beacon; `POC_ERRNO=0` control |
| git history | no dump blob; largest blob 511,333 B |

### Public

| URL | Use |
|---|---|
| https://github.com/soniciso1/relapse/blob/main/offsets/13.60.js | 13.60 `syscall_map`; `_umtx_op=0x1AEB0` |
| https://github.com/ps5-payload-dev/sdk/blob/v0.45/crt/kernel.c | 14.00/14.10 kernel offsets |
| https://github.com/ps5-payload-dev/sdk/pull/77 | flatz’s 14.00 confirmation |
| https://github.com/terrafirma2021/ps5-13.60-kernel-dump | 13.60 kernel dump |
| https://github.com/ZigZagBoi1/PS5-14.10-Research | 14.10 measurements, 13.60 umtx artifact, PUP tools |
| https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/artifacts/private_1360_umtx_454/manifest.json | 13.60 umtx RVAs |
| https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/EXEC_ONLY_LIBKERNEL_14_10.md | libkernel XOM proof |
| https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/UMTX_454_EVIDENCE.md | syscall 454, SHM stub, 13.60 map |
| https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/tools/pup14/README.md | 13.60→14.10 PUP outer decrypt; kernel.bin opaque |
| https://github.com/jsrkamal2002/PS5-14.10-Research/blob/master/docs/EXEC_ONLY_LIBKERNEL_14_10.md | same XOM proof, loader details |
| https://github.com/jsrkamal2002/PS5-14.10-Research/blob/master/results/p818_fw1400_rva_20261118.md | 14.00 XOM boundary, VP-to-text |
| https://github.com/jsrkamal2002/PS5-14.10-Research/blob/master/results/p973_fw1400_got_transfer_20261118.md | 14.00 base-relative GOT does not transfer |
| https://github.com/jsrkamal2002/PS5-14.10-Research/blob/master/probes/phase12_kernel_analysis/p589-find-libkernel-drain.lua | sys 674 VM-map method |
| https://github.com/TakimuraRen/ps5-firmware-disasm | 14.00-era kernel ELF + disasm |
| https://github.com/logicalpeyote777/ps5-14.00-jailbreak-research | verified 14.00 PUP, Layer 1 block, xotext method |
| https://github.com/logicalpeyote777/ps5-14.00-jailbreak-research/blob/main/docs/pup-1400-acquisition-and-l1-block-14.00.md | 14.00 PUP hash, `0xC0184402`, Titania |
| https://github.com/logicalpeyote777/ps5-14.00-jailbreak-research/blob/main/docs/xotext-and-delta-method-14.00.md | text scan impossible; stack/data method |
| https://github.com/logicalpeyote777/ps5-14.00-jailbreak-research/blob/main/docs/deltas-are-family-specific-14.00.md | deltas are build-family-specific |
| https://github.com/ccclosed/ps5-1422-research | PC-only PUP analysis, 13.60 sysent 677/677 |
| https://github.com/zecoxao/ps5-pup-decrypt-elf | on-console PUP decrypt |
| https://github.com/zecoxao/ps5-pup-unpacker | `.dec` unpacker |
| https://github.com/symbrkrs/ps5-uart | NAND/UART stack; FTL plaintext, user data AES |
| https://github.com/MewX/ps5-official-firmware-list | 14.00 PUP hash/size |
| https://github.com/ps5-payload-dev/elfldr | payload loader for jailbroken consoles |
| https://github.com/ramalhoboss/ps5-memory-dumper | process/kernel memory dumper over ps5debug-NG |
| https://github.com/tidewell/relapse-offset-dumper | kernel offset dumper |
| https://github.com/Wigglez-sudo/ps5dump-12xx | 12.xx kernel/hv dumper |
| https://github.com/Gl0ttis/ps5-13.20-kernel-dumper | 13.20 kernel dumper |
| https://psdevwiki.com/ps5/Serial_Flash | W25Q16JVNIM 2 MB SPI |
| https://github.com/ps5-payload-dev/regdump | registry dumper (context) |

---

## 13. Confidence summary

| Claim | Grade | Basis |
|---|---|---|
| No **public** 14.00 libkernel dump as of 2026-11-29 | **[M]** | repository/tree/web searches; no public artifact found |
| **Local 14.00 `libkernel_web` dump exists** | **[M]** | `dump/libkernel_web.sprx`, 561,388 B, SHA-256 `fc11…`, FreeBSD ELF build `J03984597` |
| **14.00 `_umtx_op` = `0x1D740`** | **[M]** | stub bytes at RVA `0x1D740`; `libkernel_web_stubs.js:454`; `14.00.js` |
| 14.00 `_umtx_op` = `0x1B0A0` | **refuted** | wrong by `0x2CA0`; close-delta does not hold |
| 13.60 `_umtx_op` libkernel_web RVA `0x1AEB0` | **[M]** | Relapse 13.60 `syscall_map`; `close=0x1C310` cross-check |
| 14.00 libkernel text/ELF header is XOM | **[M]** | 14.00 p818 + 14.10 1183b; base-page read kills WebContent |
| 14.10 `UMTX_OP_SHM` is a stub | **[M]** | ZigZag probes 151a–152k |
| 14.00 `UMTX_OP_SHM` is a stub | **[I]** | same kernel branch; probe15/16 will settle it |
| 14.00 PUP Layer 1 key is in Titania | **[M]** | logicalpeyote/deepkicks; `0xC0184402` |
| 13.60 console can outer-decrypt 14.10 PUP but not kernel/system | **[M]** | PUP14 README |
| Public 14.00 kernel ELF is genuine PS5 kernel | **[M]** | FreeBSD ELF, PS5 build paths, 14.00 text/data geometry |
| Public 14.00 kernel ELF is exactly 14.00 | **[I]** | layout matches; exact build ID unverified |
| Local dump is exactly the console's 14.00 build | **[I]** | hash/build ID still to be confirmed with the provider |
| sys 674 can locate libkernel data segment | **[I]** | tested in 14.10 game sandbox; WebContent reachability unknown |
| Chunked data-page dump can find `_umtx_op` | **[I]** | fallback only; local dump already gives `0x1D740` |
| Public 14.00 kernel exploit exists | **[U]** | rumors only; no artifact |

---

*End of WS5 report. Local-only; no code, commit, or upload.*
