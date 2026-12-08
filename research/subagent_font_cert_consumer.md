# Subagent report — font/cert consumers and page-cache-corruption feasibility

**Date:** 2026-12-01
**Target:** retail PS5 14.00 (`26.06-14.00.00`), sandboxed WebContent (uid 1,
`is_in_sandbox=1`)
**Kernel image:** `dump/kernel_1400/kernel_1400.elf` (text base
`0xffffffff80210000`, VA→file = `VA − 0xffffffff80210000 + 0x10000`)
**Local userland dumps:** `dump/libSceNKWebKit.sprx` (60,177,424 B, plain ELF),
`dump/libSceLibcInternal.sprx`, `dump/libkernel*.sprx`
**Primitive:** CVE-2026-127748 (`tcp_pulloutofband` + loopback `sendfile`),
confirmed on hardware (probe64/65)
**Scope:** static/local analysis and a falsification design. Only this report
was written. Nothing was run in this report, and nothing was committed, pushed,
uploaded or published.

**Verdict in one paragraph.** **No — a page-cache-corrupted plaintext font or
cert is not a credible route to code execution in a more privileged process than
WebContent.** The files are consumed by ordinary userland parsers: FreeType /
HarfBuzz / fontconfig for the fonts, and LibreSSL / libcurl / libSceSsl for the
certificate list. WebKit links those libraries directly, so the *browser*
parses them in its WebContent/UI processes (fonts) and its network process
(certs). The VSH shell is a strong inferred consumer of the same system fonts
(`libSceVshFreeType` / `libSceVshHarfBuzz`, SST system typefaces), but its
parser is SELF-wrapped and is not in any local dump. The only local cert parser
(the kernel `pslinkCrypto_*` AKE verifier) does **not** read `common/cert`; it
consumes in-memory DER. The corruption the primitive can produce is a one-byte
neighbour copy or a bounded page-tail left shift. Its most aggressive shape —
deleting a zero high byte of a 32-bit length — can promote a 36 KB table length
to 9.3 MB, but the reference FreeType versions (2.11.1 and 2.14.1, both locally
available) validate every table offset/length against the stream size and clamp
CFF INDEX offsets, so the result is a parse failure. LibreSSL fails closed on a
malformed DER length, and nothing in a one-byte deletion can synthesise a trust
anchor or a public key. Timing also works against the attacker: the VSH and the
app UI most likely parse their fonts at startup, before WebContent runs, so a
later page-cache edit cannot rewrite already-parsed table directories. The only
concrete experiment worth doing is a falsifier (inflate `numTables` at font
offset 4), and its expected outcome is a fallback/parse error or a crash — not
code execution.

---

## 0. Evidence rules

- **Confirmed (local binary):** instruction bytes, ELF headers, `readelf`
  output and `host.log` beacons from the existing probes.
- **Confirmed (reference implementation):** FreeType 2.11.1 and 2.14.1 source
  trees on this machine
  (`~/.cargo/.../freetype2`, `~/shadPS4/externals/freetype`).
  These are *not* the console binaries; they are used only to establish what a
  standard FreeType does with the corrupted fields. The console's FreeType
  version is unknown and its PRX is SELF-wrapped.
- **Confirmed (hardware):** probe62/64 (this report re-reads the beacons in
  `host.log`), probe203/204/205 (`research/pivot_findings.md`).
- **Inference:** explicitly labelled; the VSH font consumer and the system
  TLS consumer are inferences because their binaries are not in the local dumps.

The honest limit of this report: the parsers that actually matter
(`libSceVshFreeType`, `libSceFontGsm`, `libSceLibreSsl3`, `libSceSsl`,
`libcurl`) are **absent** from the local dumps, and the system library tree is
SELF-wrapped on the console (probe205/206 confirm the `54 14 f5 ee` container
for `libSceLibcInternal` and the `Sce.Vsh.*` DLLs; the same tree is the working
model for the rest). No claim of a specific parser bug can be made from the
current position; what can be established is which fields the primitive can
corrupt and whether the reference parsers accept them.

---

## 1. The files, exactly

### 1.1 Inventory (probe62, re-read from `host.log`)

probe62 listed `<app>/common/{font,font2,cert,lib}` with `getdents`. The beacon
buffers decode to:

| dir | entries |
|---|---|
| `common/font` | `DFHEI5-SONY.ttf`, `SCE-RDC-B-JPN.otf`, `SCE-RDC-R-JPN.otf`, `SCEPS4Yoongd-{Bold,Light,Medium}.otf`, `SIE-RDC-Pr5N-{B,M}-JPN.otf`, `SST-{Bold,BoldItalic,Italic,Light,LightItalic,Medium,MediumItalic,Roman}.otf`, `SSTArabic-{Bold,Light,Medium,Roman}.otf`, `SSTAribStdB24-Regular.ttf`, `SSTJpPro-{Bold,Regular}.otf`, `SSTThai-{Bold,Light,Medium}.otf` (26 fonts) |
| `common/font2` | `DFHEI5-SONY2022.ttf`, `SIE-EmojiStyle-PS5.ttf` |
| `common/cert` | `CA_LIST.cer` (one file) |

This is the **system** font set: Sony's SST family, Japanese (`SSTJpPro`,
`SCE-RDC-*-JPN`, `SIE-RDC-Pr5N-*-JPN`), Chinese (`DFHEI5-SONY*`), Arabic
(`SSTArabic`, `SSTAribStd`), Thai (`SSTThai`) and emoji. It is not a game
package's private font set.

Note: probe63 tried `common/cert/CA_LIST.cert` (`.cert`, a typo) and the open
returned `-1`; the cert bytes were **never captured**. Only the directory entry
`CA_LIST.cer` is known. All cert statements below are consequently about the
file name/role, not its bytes.

### 1.2 The jail tree is the system tree

The alias result is already settled in `research/pivot_findings.md`:

- probe203 lists `<app>/common/lib` and `<app>/common_ex/lib` as the system
  library set (`libSceAgc*`, `NKWebProcess.self`, `NKNetworkProcess.self`,
  `NKUIProcess.self`, `Sce.Vsh.*.dll.sprx`, ...).
- probe204 shows `common` has a **different `st_dev` from the app directory**,
  i.e. it is a mount, not a sandbox subdirectory.
- The kernel resolver `m2bfs_lookup` (`0xffffffff80d4c0b9`) builds
  `/<root>/common/lib/<name>.sprx` with `<root>` = literal `"system"` for a
  normal process and `proc->p_randomized_path` for a sandboxed one
  (`research/subagent_jail_consumers.md` §2.2).

So `<app>/common/font` is the sandbox name of the system font directory. The
files are **plaintext** (probe64 read `SST-Roman.otf` directly). Whether the
mount shares the vnode/page cache with the system tree is still technically a
hypothesis (probe204 proves a mount, not its source); if it were a private
copy, even the same-privilege part of this lane would collapse. The rest of
this report assumes the likely case: a bind/nullfs mount of the system tree,
therefore a shared page cache.

---

## 2. Consumer map

### 2.1 Fonts: who parses them

**Confirmed from the WebKit ELF's `DT_NEEDED` list** (`readelf -d
dump/libSceNKWebKit.sprx`):

```
libfontconfig.prx
libSceVshFreeType.prx
libSceVshHarfBuzz.prx
libSceVshJpeg.prx / libSceVshPng.prx / libSceVshWebP.prx
libcurl.prx
libSceLibreSsl3.prx
libSceIcu.prx, libcairo.prx, libSceLibcInternal.prx, ...
```

WebKit therefore links the font stack **directly**. The dump also contains the
WebKit source tag
`Source/WebCore/platform/graphics/freetype/FontCacheFreeType.cpp`, the
font-format strings `color-cbdt`, `color-colrv0`, `color-colrv1`, `color-sbix`,
and `RemoteRenderingBackend_CacheFontCustomPlatformData` — i.e. the browser
expects FreeType to parse the OTF/TTF tables (including colour emoji), not just
to blit pre-rendered glyphs.

The processes that load `libSceNKWebKit.sprx` (probe203 listing,
`research/pivot_findings.md`) are:

| process image | role | privilege |
|---|---|---|
| `NKWebProcess.self` | the WebContent child | uid 1, `is_in_sandbox=1`, app authid (the process we already control) |
| `NKUIProcess.self` | browser UI / app main | app authid, not the WebContent sandbox (inference from process role) |
| `NKNetworkProcess.self` | network child | sandboxed, network caps |

So the *confirmed* font consumer is the WebKit family itself. The UI process is
a plausible font consumer for its own chrome, but it is still the browser app,
not a system process.

**The VSH shell (strong inference, not locally provable).** Two independent
signals point at it:

1. `libSceVshFreeType.sprx` / `libSceVshHarfBuzz.sprx` are the Vsh-prefixed
   FreeType/HarfBuzz builds in `system_ex/common_ex/lib` (kernel strings
   `/common_ex/lib/libSceVshFreeType.sprx`, `...HarfBuzz.sprx`,
   `...Jpeg/Png/WebP/Brotli.sprx`). The `Vsh` prefix is the shell/UI stack.
2. `common/font` contains the **system UI typeface** (SST Latin/Arabic/Thai,
   SSTJpPro, DFHEI5 Chinese) plus Japanese system fonts. The multi-language VSH
   UI renders exactly these scripts. The `font2` directory is the
   CJK/emoji fallback (`DFHEI5-SONY2022.ttf`, `SIE-EmojiStyle-PS5.ttf`).

There is **no font daemon**. A search of the kernel's process/thread name list
found `SceShellUI`, `SceSysCoreApp`, etc., but nothing font-related; the only
font-named *sysmodule* in libkernel's table is `libSceFontGsm` (`libkernel_web.sprx`:
table entries at VA `0xb5220`/`0xb5238` point to `libSceFontGsm.prx`/`.sprx`),
i.e. a loadable library, not a service. Font parsing is therefore in-process in
whichever program loads FreeType / FontGsm.

**Which FreeType does the VSH use?** The system tree carries both the generic
`libfreetype.sprx` + `libharfbuzz.sprx` + `libfontconfig.sprx` and the
`libSceVsh*` builds. WebKit NEEDs only the `libSceVsh*` ones. The generic pair
has a different consumer (games/apps are as plausible as the shell); the VSH
shell is one plausible consumer of the system fonts. This is inference, not
proof.

### 2.2 Certificates: who parses them

**`CA_LIST.cer` is the system CA list**, one file in the system `common/cert`
directory. The name and the single-file layout are consistent with the
`libSceSsl` system trust store (inference: the file bytes were never read).

**Confirmed from the WebKit dump:** WebKit links `libcurl.prx` and
`libSceLibreSsl3.prx`; it contains:

```
void WebCore::CurlSSLHandle::setCACertData(CertificateInfo::Certificate &&)
void WebCore::CurlSSLHandle::setCACertPath(String &&)
virtual void WebKit::NetworkDataTaskCurl::curlDidFailWithError(...)
```

so the browser's **network process** parses a CA bundle through libcurl +
LibreSSL. The actual `CA_LIST.cer` path string is not in the WebKit dump (the
app sets it through `setCACertPath`), so the exact binding to that file is
inference. The system tree also has `/common/lib/libSceSsl.sprx` and
`libSceLibreSsl3.sprx` for the non-WebKit clients; a privileged system service
that uses `libSceSsl` would read the same system CA store.

**The kernel does not consume this file (confirmed negative).** The kernel image
contains a LibreSSL-derived certificate verifier, but it is the PSLINK/AKE
secure-link path:

- `pslinkCrypto_genHostDer1` / `pslinkCrypto_genDer1` at `0xffffffff80522e50`
- `pslinkCrypto_hostCheckDer2` at `0xffffffff805230f0`
- `pslinkCrypto_decodeDer2` around `0xffffffff80523853`
- string `"Error CheckCaCert 0x%08x"` at VA `0xffffffff814aa3c1`, xref at
  `0xffffffff805239d9`; `"Error CaCert decode 0x%08x"`,
  `"Append CaCert error"`, `"CA Cert type invalid: ..."` cluster in the same
  function family.

The function takes four **in-memory** pointers (`rdi`, `rsi`, `rdx`, `rcx`), and
its calls are small helpers that look like `memcmp`/`memcpy`/`malloc` plus the
`pslinkCrypto_*` routines — no `vn_open`, `namei`,
or path string. It is the console's host-authentication certificate check, not
a consumer of `common/cert/CA_LIST.cer`. There is no `CA_LIST` string in the
kernel, libkernel, libc or WebKit dumps.

### 2.3 Privilege table

| consumer | process | cred (as far as known) | evidence |
|---|---|---|---|
| fonts | `NKWebProcess` (WebContent) | uid 1, sandboxed, app authid | confirmed (we run here) |
| fonts | `NKUIProcess` (browser UI) | app authid, outside the WebContent sandbox (inference) | probe203 listing + WebKit role |
| certs | `NKNetworkProcess` | sandboxed network child | WebKit `NetworkDataTaskCurl` |
| fonts | VSH `SceShellUI` / shell UI stack | **system authid** (inference) | `libSceVsh*`, SST system fonts, `SceShellUI` process name |
| certs | system `libSceSsl` clients (update/PSN/etc.) | **system** (inference) | `libSceSsl.sprx` in the system tree; CA-list name |

The only **more privileged than WebContent** consumers are the inferred VSH and
the system TLS clients. The app UI process is likely a real sandbox step (app
main vs sandboxed child) but not a system process.

---

## 3. What the primitive can actually do to a parser field

### 3.1 Reachable transformations (from the weaponize report)

The confirmed primitive is `bcopy(cp+1, cp, L)` inside one mbuf page piece:

```
file[T+i] = file[T+i+1]   for i = 0 .. L-1
L = E - T - 1,  E = min(segment end, page end)
```

- **Clean single byte** (`L = 1`): `file[T] := file[T+1]`, no other byte
  changed. Proven at the page-tail anchor `T = page_end - 2` (page size
  `0x4000`).
- **Page-tail shift** at any other `T`: the byte at `T` is deleted, the rest of
  the page (up to `E`) shifts left, and the last byte is duplicated. `L` can be
  up to `0x3fff`.
- **No** right shift, insertion, arbitrary-value write, cross-page shift, or
  out-of-file write.

The arbitrary-offset `L = 1` method (window-edge / calibrated two-shot) is
described in `research/subagent_pagecache_weaponize.md` §2.4 but **has not been
demonstrated on hardware**. This matters a lot here: the demonstrated operation
at a font/cert header offset is the page-tail shift, which does not edit one
field cleanly — it shifts the whole page tail.

The most dangerous *value* shape is nevertheless real: a big-endian 32-bit
length like `00 00 8e 0c` can become `00 8e 0c 44` (9.3 MB) by deleting the
second byte, because the next byte (`0x8e`) is promoted into the high position.
A clean `L=1` at the second (high) zero byte gives `00 8e 8e 0c` (also 9.3 MB). This is the
"length promotion" the primitive can do; whether it matters is entirely a
parser-validation question.

### 3.2 The actual font header (probe64 beacon)

probe64 read the first 64 bytes of `/RY4BD8rpuW/common/font/SST-Roman.otf`:

```
4f 54 54 4f 00 0c 00 80 00 03 00 40   OTTO, numTables=0x000C,
43 46 46 20 35 bc 74 6f 00 00 1a 64 00 00 8e 0c   'CFF ' chk=35bc746f off=0x1a64 len=0x8e0c
44 53 49 47 ee 30 3d dd 00 01 3b 40 00 00 19 a8   'DSIG' off=0x13b40 len=0x19a8
47 50 4f 53 8c 54 22 ec 00 00 a8 70 00 00 78 ca   'GPOS' off=0xa870 len=0x78ca
47 53 55 42 ...                                    'GSUB' ...
```

It is an **OTTO/CFF** font with 12 tables. The `DSIG` table ends at
`0x13b40 + 0x19a8 = 0x154e8`, which is exactly the file size the confirmed
`sendfile` returned (`sbytes = 0x154e8`). The table directory occupies
`0x0C .. 0xCC` in **page 0**.

The confirmed deletion in probe64 was at file offset `0x54e8` (a CFF/charstring
page), not in the header. The header is untouched there.

### 3.3 Concrete hostile-field analysis: `numTables` at offset 4

Because the header sits at the start of page 0, the only demonstrated way to
reach offset 4 is a page-tail shift with `T=4`, `E≈0x4000`, `L≈0x3ffb`. That
deletes byte 4 and shifts the whole first page. The header becomes:

```
orig: 4f 54 54 4f 00 0c 00 80 00 03 00 40 43 46 46 20 ...
new : 4f 54 54 4f 0c 00 80 00 03 00 40 43 46 46 20 35 ...
       numTables=0x0C00  searchRange=0x8000  entrySelector=0x0300  rangeShift=0x4043
```

`numTables` jumps from 12 to 3072. The reference FreeType versions do **not**
reject 3072 up front; they accept it and then validate each directory entry.
The directory entries are also shifted by one byte, so their tags/offsets/
lengths are no longer aligned (`'CFF '` becomes `"FF 5"`, the CFF offset
`0x00001a64` becomes `0x001a6400`, etc.).

What the reference FreeType does
(`src/sfnt/ttload.c`, both 2.11.1 and 2.14.1):

1. reads `numTables`; for an `OTTO` face it sets `valid_entries = numTables`
   (the non-OTTO `check_table_dir` sanitizer is skipped);
2. `FT_QNEW_ARRAY(face->dir_tables, num_tables)` — allocates 3072 entries;
3. `FT_STREAM_SEEK(offset + 12)` then `FT_FRAME_ENTER(num_tables * 16L)` —
   requests `0xC00 * 16 = 0xC000` = 49,152 bytes. The font has 87,272 bytes,
   so the frame read succeeds;
4. `FT_Stream_EnterFrame` itself rejects `count > stream->size`; a larger
   `numTables` (e.g. 0xFF00) fails there. The `dir_tables` array is allocated
   first, so a huge value is a small allocation/DoS (bounded by `uint16_t`),
   still not an out-of-bounds access;
5. for each of the 3072 entries it checks
   `entry.Offset > stream->size` → skip, and
   `entry.Length > stream->size - entry.Offset` → skip (with an `hmtx`/`vmtx`
   clamp exception). All misaligned garbage entries fail one of these;
6. duplicates are ignored, first wins; if no valid `head`/`maxp`/`CFF `/...
   entry survives, face creation returns `Unknown_File_Format`.

The observed header corruption therefore produces **no out-of-bounds access at
the directory layer** in either reference version: the frame is inside the file,
every table is clamped to the file, and the misaligned entries are discarded.
A garbage entry that happened to spell a known tag could still be handed to
that table's own parser, but with the directory shifted by one byte the real
`CFF `/`head`/`maxp`/`cmap` entries are not found, so face creation fails
before that. The realistic outcome is "font not usable / fallback font", not
memory corruption.

This is the single most promising field in the whole font lane, and it already
fails closed.

### 3.4 CFF/charstring fields

The CFF table is `0x1a64 .. 0xa870`. Deleting a byte inside the CFF INDEX
offsets or a Type 2 charstring:

- shifts the offset array / charstring bytes;
- FreeType's CFF INDEX accessor clamps the next offset to the stream size
  (`cff_index_access_element`: `off2 > stream->size + 1` →
  `off2 = stream->size - data_offset + 1`), so an inflated offset becomes a
  truncated element, not an OOB read;
- the charstring interpreter has an explicit operand stack and bounds checks;
  a shifted program is either a different valid-looking program (wrong glyph)
  or an invalid one (`Invalid_File_Format`).

No deterministic write is reachable from a one-byte shift. A version-specific
interpreter bug cannot be excluded, but it cannot be identified without the
console's FreeType binary. The realistic worst cases are a parse error, a
fallback font, a crash, or an out-of-bounds *read* that leaks heap bytes into a
glyph/log (an info-leak, not code execution).

### 3.5 Certificate DER fields

`CA_LIST.cer` was never dumped, so the analysis is generic. A DER certificate
begins `30 82 LL LL` (SEQUENCE, long-form 2-byte length). A one-byte deletion
can:

- change a length to the next byte's value (larger or smaller);
- turn long-form into short-form (if a deletion hits the `0x82` tag), making
  the parser consume a different number of bytes;
- shift the TBS/signature so the signature no longer verifies.

Trust anchors are often not self-signature-checked, but the **public key** is
what grants trust. A one-byte deletion cannot synthesise a new public key, a
new name, or a new leaf; it can only truncate/shift an existing anchor. Removing
a name constraint from an existing root would only help an attacker who already
has a leaf signed by that root's private key. The practical outcomes are
ASN.1 parse errors, a failed TLS handshake, or (worst case) a large allocation.
LibreSSL's ASN.1 parser is strict and fail-closed.

The kernel's LibreSSL code does not apply: it verifies the PSLINK/AKE host
certificate from in-memory DER, not `common/cert/CA_LIST.cer` (§2.2).

One caveat that cannot be resolved without the library: a permissive fallback
(treating an invalid/empty CA list as "do not verify") would be a **TLS trust
bypass**, not code execution. Nothing in the local dumps shows such a fallback;
the standard libcurl/LibreSSL behaviour is to fail the handshake. Even if it
existed, it does not cross the code-execution boundary this task asks about.

### 3.6 The precision ceiling

The demonstrated primitive is not a clean field editor except at `page_end-2`:

| target | demonstrated operation | effect on the record |
|---|---|---|
| font `numTables` at 0x04 | page-tail shift `L≈0x3ffb` | header + whole directory shifted; parser rejects |
| font table length at 0x18 | page-tail shift | directory shifted; parser rejects |
| CFF charstring mid-page | page-tail shift | a run of charstring bytes shifted; error |
| cert DER length at `page_end-2` | clean `L=1` | one length byte becomes its neighbour |
| cert DER length elsewhere | page-tail shift | rest of the cert/list shifted; error |

A clean `L=1` at an arbitrary font/cert field requires the unproven
window-edge/calibration refinement. Even with it, the parser bounds checks
remain.

---

## 4. Timing and process state (the second half of the negative)

The primitive edits the **page cache**, not the process's parsed objects.

- **Fonts.** The VSH shell and the browser UI start at boot / app launch, before
  WebContent, and most likely open their font faces during that startup. A later
  page-cache deletion cannot rewrite the in-memory
  `TT_Face`/CFF structures. It can only be seen if the consumer **re-opens** the
  file or if FreeType reads a not-yet-touched part of the file lazily (glyph
  charstrings/bitmaps are read on demand from a file stream). The former does
  not happen for an already-running shell; the latter requires the shell to
  render a glyph it has never rendered, in a font whose face is still backed by
  the file.
- **WebContent itself** can force a fresh load trivially (render text in a
  not-yet-used font family, or an emoji). That is a reliable parser-reachability
  test, but it stays in the same privilege domain.
- **The app UI process** is more reachable than the VSH: the page title/URL/tab
  text is attacker-controlled, and a title in Thai/Arabic/CJK could make the UI
  process open the corresponding font after the edit. That is a real app-level
  boundary crossing, not a system one, and still needs a parser bug.
- **The VSH** would have to re-read a font after the edit. WebContent cannot
  change the console language, the shell theme, or the shell's text; making the
  shell render a specific unused glyph is not a controllable primitive.
- **Certificates** are loaded per process/SSL context. A privileged service
  that creates a new SSL context after the edit could re-read `CA_LIST.cer`;
  this is the better *reachability* story, but the worst outcome is a failed
  handshake, not code execution.
- **Persistence.** The edit is page-cache only; the read-only system mount has
  no writeback, and eviction/reboot restores the file. The consumer must read
  the page soon after the edit.

---

## 5. Feasibility verdict

**Code execution in a more privileged process: no, on current evidence.**

Reasons, in order of weight:

1. **The parser binaries are not available.** `libSceVshFreeType`,
   `libSceFontGsm`, `libSceLibreSsl3`, `libSceSsl` and `libcurl` are not in the
   local dumps, and the system tree is SELF-wrapped (`54 14 f5 ee ...`;
   probe205/206 confirm this for `libSceLibcInternal` and the `Sce.Vsh.*` DLLs,
   and the loader treats the tree uniformly). The only local font parser
   evidence is WebKit's *plumbing* (it calls FreeType) and the reference
   FreeType sources. There is no console parser to audit, so any
   "deterministic bug" claim would be speculation.
2. **The corruption shape is wrong for a parser bug in a trusted consumer.**
   The demonstrated operation is a page-tail left shift, not a crafted font. The
   only clean single-byte write is at `page_end-2`; arbitrary-offset `L=1` is
   unproven. A page-tail shift scrambles the table directory or the DER record
   rather than editing one validated field.
3. **The reference parsers fail closed on exactly the fields the primitive
   can inflate.** FreeType checks every table offset/length against the stream
   size and clamps CFF INDEX offsets; `FT_Stream_EnterFrame` rejects a frame
   larger than the file; LibreSSL rejects malformed DER lengths. The
   `numTables` promotion is accepted (no up-front 0x0FFF-style bound in the
   reference versions) but still cannot escape the per-entry bounds checks.
4. **No trust-anchor or key synthesis.** A one-byte deletion cannot add a CA,
   a name, or a public key; it cannot turn an untrusted certificate into a
   trusted one.
5. **Timing.** The privileged consumers most likely parsed the fonts at
   startup. The cert store has better re-read odds, but fails closed.

**Strongest achievable effect:** deterministic corruption of a system asset,
leading to a parse error / fallback font / failed TLS handshake, or a crash in
the consuming process if it lazily reads the corrupted page. That is a DoS or
rendering-confusion primitive, not code execution, and not a privilege
escalation. At best, a crash in the VSH is a system-UI DoS; at worst for the
attacker, it is a visible console instability with no control.

**What would change the verdict (and why it is not a small job):**

- a decrypted `libSceVshFreeType` / `libSceFontGsm` (or `libSceSsl`) to audit,
  with a specific 1-byte-reachable validation gap that yields a controlled
  write, **and**
- proof that the VSH re-opens/re-reads the target font after the edit, **and**
- a way to make the VSH render the specific corrupted glyph.

Without the first, this is a dead end. The page-cache lane's remaining hope
was always a plaintext privileged config/registry (probed absent) or a
plaintext code/IL image (SELF, inert); fonts/certs add nothing.

---

## 6. The one concrete falsification experiment (not an exploit plan)

If someone wants to falsify the negative cheaply, the best target is the sfnt
`numTables` promotion. It tests both reachability and parser behaviour, and its
expected result is a clean failure.

**Target:** `<app>/common/font/SST-Roman.otf` (or a non-default `.otf` such as
`SSTThai-Bold.otf`; every sfnt has `numTables` at offset 4). File offset
`T = 4`, the high byte of `numTables`.

**Edit:** page-tail shift, `L = 0x4000 - 4 - 1 = 0x3ffb`, `E = 0x4000`.
Expected header:

```
4f 54 54 4f 0c 00 80 00 03 00 40 43 46 46 20 ...
numTables = 0x0C00 (3072), searchRange = 0x8000, entrySelector = 0x0300,
rangeShift = 0x4043; the 12 real entries are shifted by one byte.
```

**Trigger (from the confirmed formula):** `T=4 < s0`, with
`s0 ∈ (0x3000, 0x54e9]`:

```
X = 0                     # sendfile file offset
P = s0 - 4                # normal bytes sent before the sendfile
S = s0 + 0x10000          # urgent stream offset
F + Q = S - P = 0x10004   # sendfile length (file is 0x154e8)
```

Send `P` normal bytes on the loopback stream, then
`sendfile(fd, cli, 0, 0x10004, NULL, &sbytes)`, then `send(MSG_OOB)` on the
same socket, close the client, drain the receiver. The carrier is page 0 of the
font (`cnt=4`), so the shift hits the header.

**Consumer for a reachability test:** WebContent itself, by rendering text in a
font family it has not used yet (e.g. `SSTThai-Bold.otf` after corrupting that
file, or `SST-Roman.otf` in a fresh process). If the page falls back to another
font, the parser saw the corruption and rejected it. A crash means the parser
reached the field but mishandled it. This is same-privilege and can be done
without touching the VSH.

**A privileged-consumer test** (VSH/UI) requires the VSH/UI to re-open the font
after the edit. The app UI title-text route is the only semi-controllable one;
the VSH route is not controllable from WebContent. Do not attempt the VSH route
without a recovery plan: a bad system font can crash the shell.

**Read-only recon first (no edit):**

1. `open`/`lseek`/`read` the full `SST-Roman.otf` table directory
   (`0x0C .. 0xCC`) and the first 4 KiB of `CA_LIST.cer`; dump them. The cert
   bytes have never been captured, so its container format is currently unknown.
2. `fstat` `<app>/common/font/SST-Roman.otf` and, if `open` reaches
   `/system/common/font/SST-Roman.otf`, compare `st_dev`/`st_ino`. A match
   proves the shared vnode; a failure leaves the "private copy" falsifier open.
3. Read the font's `name` table to get the family name needed to force a fresh
   load in WebContent.

**Safety:** the edit is page-cache only and a reboot restores the file, but do
not target a font the shell is actively using for a first test. Prefer a
non-default font (SSTThai/SSTArabic) and a fresh WebContent process. Keep the
page resident until the consumer reads it.

---

## 7. References / local artefacts

- `research/subagent_pagecache_weaponize.md` — primitive precision, `L=1` at
  `page_end-2`, length-promotion limits.
- `research/subagent_sendfile_oob.md` — kernel verification and trigger shape.
- `research/subagent_jail_consumers.md` — `m2bfs_lookup`, `<root>/common/lib`,
  privilege model.
- `research/pivot_findings.md` — probe203/204/205: the jail is the system tree,
  `common` is a mount, the PRX are SELF.
- `host.log` — probe62 beacons (`font_*`, `font2_*`, `cert_*`) for the
  inventory; probe64 beacons (`b0`/`a0`) for the SST-Roman header and the
  `0x54e8` deletion; probe63 `f_cert` = `-1` for the `.cert` typo.
- `dump/libSceNKWebKit.sprx` — `readelf -d` NEEDED list; `FontCacheFreeType`,
  `CurlSSLHandle::setCACertPath`, `NetworkDataTaskCurl`, color-font strings.
- `dump/libkernel_web.sprx` — `libSceFontGsm.{prx,sprx}` module-table entries
  at VA `0xb5220`/`0xb5238`.
- `dump/kernel_1400/kernel_1400.elf` — `pslinkCrypto_*` at
  `0xffffffff80522e50`/`0xffffffff805230f0`; `"Error CheckCaCert"` at
  `0xffffffff814aa3c1`.
- `~/shadPS4/externals/freetype` (2.14.1) and
  `~/.cargo/.../freetype2` (2.11.1) — reference `ttload.c`,
  `ftstream.c`, `cffload.c` bounds checks.
- `dump/sysent_1400.csv` — no font/cert syscall; the parsers are userland.
