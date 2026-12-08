# Confirmed: CVE-2026-127748 page-cache write on PS5 14.00

**Date:** 2026-11-30
**Target:** PS5 14.00 retail, WebContent sandbox (uid 1), Sep 9 2026 kernel
**Status:** confirmed on hardware, deterministic, no race

---

## 1. Summary

The 14.00 kernel is vulnerable to FreeBSD-SA-26:93 / CVE-2026-127748.
`tcp_pulloutofband()` removes an urgent byte by shifting the rest of the
receive mbuf left in place, without checking `M_WRITABLE`. When the sender
uses `sendfile(2)` on loopback TCP, the mbuf can reference the file's
page-cache page. The shift therefore **modifies the cached contents of a file
the caller can only read**.

This gives a userland process a **1-byte deletion at an attacker-chosen file
offset**, with the tail of the mbuf (the rest of the page) shifted left by one.
The write is coherent: re-reading the file through a fresh `open()`/`pread()`
sees the corrupted page.

On FreeBSD this is a local privilege escalation. On PS5 it is a sandbox
escape primitive: WebContent (uid 1) can corrupt any readable file whose page
cache is shared with a more privileged process or with a system service.

---

## 2. Kernel evidence

The vulnerable function is at `0xffffffff809eb210` (14.00, Sep 9 2026
kernel), found via the `tcp_pulloutofband` `__func__` string xref at
`0xffffffff809eb252`:

```c
/* 0xffffffff809eb210 */
... find mbuf/cnt ...
tp->t_iobc = *cp;
tp->t_flags |= TF_OOB;
memcpy(cp, cp + 1, m->m_len - cnt - 1);   /* 0xffffffff809eb296 */
m->m_len--;
```

There is no `M_WRITABLE` / `m_makewritable` test. The fix (FreeBSD
2026-11-17) adds it; 14.00 shipped 2026-09-09 and does not contain it.

---

## 3. Reproduction

Working probe: `document/en/ps5/src/poc/payload.probe64.js` and
`payload.probe65.js` (probe65 reads the right page).

Chain:

1. `socket(AF_INET, SOCK_STREAM)`, `bind(127.0.0.1:0)`, `listen`,
   `getsockname` (shared sockaddr), `connect`, `accept`.
2. `open("/RY4BD8rpuW/common/font/SST-Roman.otf", O_RDONLY)`.
3. `setsockopt(sender, SOL_SOCKET, SO_SNDBUF, nbytes + 65536)`.
4. `setsockopt(receiver, SOL_SOCKET, SO_RCVBUF, 65536)` — keep the file in
   flight.
5. `sendfile(fd, sender, 0, 131073, NULL, &sbytes, 0)`.
6. `send(sender, "A", 1, MSG_OOB)`.
7. `close(sender)`.
8. Drain the receiver with repeated `recv()` until EOF. `tcp_input` pulls the
   urgent byte and performs the shift.

`sendfile` returned 0 and `sbytes = 0x154e8` (the font is 0x154e8 bytes).

### Observed corruption

Read window at file offset `0x54e0`:

```
before: dd 13 00 13 e9 35 0a 13 fb 3a f9 91 15 13 ed a5
after:  dd 13 00 13 e9 35 0a 13    3a f9 91 15 13 ed a5
```

The byte at file offset **0x54e8** was deleted and every following byte in the
page shifted left by one. `0x54e8 == (sbytes + 1) & 0xffff` — exactly the
wrapped 16-bit TCP urgent pointer (`th_urp`), which makes
`tcp_pulloutofband()` walk into the sf_buf-backed sendfile data.

Adjacent windows confirm the same shift:

```
before 0x5500: 42 1d 13 c9 84 0a ...
after  0x5500: 1d 13 c9 84 0a ...
```

The font's first page (ELF/OTF header) is unchanged, as expected.

---

## 4. Primitive parameters

- **Target file:** any regular file the process can `open(O_RDONLY)` and
  `sendfile`.
- **Target offset:** `offset + ((nbytes + 1) & 0xffff) - 1` into the file
  (with a normal-data prefix `P` sent before `sendfile`, the offset can be
  tuned further). In practice the urgent pointer is 16-bit, so the shift
  lands within the first 64 KiB of the sendfile stream; `sendfile`'s `offset`
  argument moves that window anywhere in the file.
- **Effect:** delete one byte at the target; shift the rest of the mbuf
  (normally the rest of the 4 KiB page) left by one; drop the last byte of
  the mbuf.
- **Coherence:** page cache is shared with `mmap`, so a mapped executable page
  is changed for every process that maps the file.
- **Repeatability:** deterministic; no race. Multiple urgent sends can shift
  the same page repeatedly.
- **Requirements:** loopback TCP works from WebContent; `sendfile` works;
  the font/app-data tree is readable. All confirmed.

---

## 5. Why this matters for the jailbreak

The write is a sandbox escape, not kernel R/W by itself. To reach kernel R/W
and the debug menu, it must be turned into code execution in a process with
more authority than WebContent.

Candidate directions:

1. **Corrupt a shared library code page.**
   `/RY4BD8rpuW/common/lib/` contains system `.sprx`/`.elf` libraries
   (`libSceAcm`, `libSceAgc`, `libSceAjm`, `libSceAudio*`, `libScePlayReady*`,
   `citroncore.elf`, ...). If a privileged process maps one of these, a
   targeted page shift changes its code in place. A one-byte shift is
   destructive, so the useful variants are:
   - target the **last byte of a page** (shift length 1), changing a single
     instruction byte to a duplicate of its neighbour;
   - target a **jump/function-pointer table** where a shifted byte redirects
     to another valid entry;
   - target a **page that is not executed after the write** but is used as
     data (config, string, vtable) until a later trigger.

2. **Corrupt a read-only config/asset parsed by a privileged process.**
   The app tree contains `cert/`, `font/`, `font2/`, `lib/`, and a
   randomized data root. If a system service re-reads one of these, a shifted
   string can change a path or a feature flag.

3. **Corrupt the browser's own library** (`libSceNKWebKit.sprx`) to gain
   native code execution in WebContent. This is not an escalation by itself
   (the ROP harness already gives arbitrary syscalls), but it can simplify
   payload staging and remove the ARW harness from the critical path.

4. **Use the write to patch a privileged daemon's code** so that it performs
   the RCMgr debug-menu calls (`regmgr_call` / the debug-menu keys) or loads a
   kernel exploit on our behalf. The debug-menu keys are registry entries in
   RCMgr; code running in the right service can set them without kernel R/W.

The next research step is to enumerate which of the readable `common/lib`
libraries are mapped by privileged processes and pick a one-byte-shift target
that yields controlled execution (or a config change) rather than a crash.

---

## 6. Caveats

- The font page at `0x54e8` is corrupted in the page cache for this boot. It
  is a read-only mount, so no disk writeback is expected, but font rendering
  may be affected until the page is evicted. Use a different font for further
  tests.
- A page shift is destructive. Do not target a library page that WebContent
  itself executes unless the intent is to crash this process.
- The app data dir name (`RY4BD8rpuW`) was stable across the tested runs; a
  cold boot may change it. `randomized_path(602)` returns the current name in
  a user buffer, but string concatenation is not available in the ROP plan.
  For now, confirm the name per cold boot (the path dump in the probe) before
  running a hard-coded path.

---

## 7. Files

- `document/en/ps5/src/poc/payload.probe64.js` — official-test-shaped trigger.
- `document/en/ps5/src/poc/payload.probe65.js` — same, reads back 0x5000.
- `research/hardware_results.md` — probe log entries.
- FreeBSD advisory: `FreeBSD-SA-26:93.tcp` (2026-11-17), CVE-2026-127748.

---

## 8. Offset calibration and current limit (2026-11-30)

- Target formula: `target_file_offset = sbytes & 0xffff` for a partial
  `sendfile`, or `file_size & 0xffff` when sending to EOF.
- Calibration: `sendfile(libSceAgc.sprx, 0x15ffe)` (`sbytes=0x15ffe`) shifted
  exactly at file offset **0x5ffe**, the last two bytes of page 0x5000:
  `4d 3a bb 12` → `4d 3a 12 b6`. The shift starts at the chosen offset; the
  collateral is the remainder of the mbuf (2 bytes at this page-end target).
- Early pages are not `sf_buf`-backed: targets at 0x2ffe/0x3000 produced no
  page-cache change. Page 0x5000 is `sf_buf`-backed. Targets should be chosen
  in pages >= 0x5000 (or verified per file).
- The visible app libraries are **SELF/PRX containers** (magic
  `54 14 f5 ee`): `libSceAgc.sprx` = 0x17f5a, `citroncore.elf` = 0x7aad4.
  `common_ex` is empty, and `libSceNKWebKit.sprx` is not visible in the
  sandbox. Corrupting the page cache of a compressed/signed container does not
  give controlled code.

**Conclusion:** CVE-2026-127748 is confirmed and precisely controllable, but
weaponizing it to code execution requires a plain-ELF file mapped by a
privileged process (or a privileged consumer of a shifted data/config page),
which the current sandbox does not expose. Keep it as a second-stage primitive
and pivot to the reachable kernel syscall bugs (`free_stack`, `blockpool_*`,
socket option filter).

### 8.1 Managed shell libraries are also SELF containers (2026-11-30)

`/RY4BD8rpuW/common_ex/lib` is the shell's managed library set
(`Sce.Vsh.Registry.dll.sprx`, `Sce.Vsh.ShellUI.AppSystem.dll.sprx`,
`Sce.Vsh.ShellUI.BGLayer.dll.sprx`, `Sce.Vsh.ShellCoreUtilWrapper.dll.sprx`,
`Sce.Vsh.SQLite.dll.sprx`, `Microsoft.CSharp`, `Mono.*`, `I18N.*`, ...).
All five probed managed DLLs start with `54 14 f5 ee` (SELF/PRX), not `MZ`/PE
or `BSJB`:

| file | size |
|---|---|
| `Sce.Vsh.Registry.dll.sprx` | 0x17657 |
| `Sce.Vsh.ShellUI.AppSystem.dll.sprx` | 0x8b854 |
| `Sce.Vsh.ShellUI.BGLayer.dll.sprx` | 0x4ea2a |
| `Sce.Vsh.ShellCoreUtilWrapper.dll.sprx` | 0x15177 |
| `Sce.Vsh.SQLite.dll.sprx` | 0x26427 |

`libSceNKWebKit.sprx` is 0x18e524e bytes in the app tree (SELF), while the
decrypted ELF dump is 0x3963c10 — the loader decrypts/decompresses, so
page-cache corruption of the container does not reach mapped code.

**Final status of the page-cache route:** confirmed, precise, and
Sony-unpatched, but every visible code container is SELF/PRX. It cannot be
weaponized to code execution from this sandbox without a plain-ELF/plain-IL
consumer or a parser bug. Keep it as a second-stage primitive; pivot to the
reachable kernel syscall bugs.
