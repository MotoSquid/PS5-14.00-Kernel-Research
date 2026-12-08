# Subagent report — MEDIA and SAVE files as page-cache consumers: can a 1-byte deletion reach a more privileged process?

**Date:** 2026-12-01
**Target:** retail PS5 14.00 (`26.06-14.00.00`), sandboxed WebContent (uid 1, `is_in_sandbox=1`)
**Kernel image:** `dump/kernel_1400/kernel_1400.elf` (text base `0xffffffff80210000`,
VA→file = `VA − 0xffffffff80210000 + 0x10000`)
**Primitive:** CVE-2026-127748, confirmed on hardware 2026-11-30 — a deterministic
left-shift/deletion in the page cache of any readable file, reduced to
`file[T] := file[T+1]` (`L = 1`) in the best case.
**Scope:** static analysis of the kernel + local dumps, plus non-destructive probe
design. The only file written is this report. Nothing was committed, pushed, uploaded
or published.

**Verdict up front.** Both routes are dead ends for code execution in a more
privileged process, for different reasons:

* **SAVE (`/user/home/<id>`)** is dead at the *file-class* level, before any parser is
  reached. What lives there is the raw, block-encrypted PFS image (`savedata_prospero`
  / `sdimg_*`), protected by per-block ICV/hash checks; the decrypted save tree only
  exists in the owning title's mount (`/mnt/pfs/...`, `/mnt/sandbox/<title>/savedataX`)
  and is not the file WebContent can address. The `SceSaveData` system service is a
  *storage manager* (mount/format/snapshot over `/dev/ntb0.savedata*`), not a file
  parser. A page-cache deletion of a save image is ciphertext corruption that the PFS
  layer rejects with `EICV`; at best it is a save-load DoS.
* **MEDIA (`/av_contents`)** is the only real cross-process page-cache channel — the
  PS5 capture store (`photo`, `sdr`, `extra`, `video`) is a nullfs mount shared with
  the Media Gallery system app and the browser sandbox — but the primitive cannot
  present that consumer with a *parseable* mutation: the only clean single-byte edit
  sits at a 16 KiB page boundary or at `filesize-2`, which in a PNG/JPEG/MP4 lies in
  compressed payload, never in a structural field; any other target shifts the rest of
  the page and trips zlib/CRC/box-size checks. The gallery's decoders
  (`libSceVshJpeg/Png/WebP`, `libSceAvPlayer`, `libSceBeisobmf`) are the same library
  family WebContent already feeds arbitrary attacker bytes to, and none of them is in
  the local dump set, so the required "deterministic parser bug" is neither local nor
  reachable by the mutation the primitive can produce.

No concrete exploit plan can be justified from this evidence. Section 6 gives the
read-only probe and the explicit conditions under which the lane would have to be
re-opened; one of those conditions (writable capture store) would actually be a more
serious finding than the page-cache route and should be checked first.

---

## 0. Evidence rules

* **[L] Confirmed local** — instruction bytes / strings read out of the 14.00 kernel
  image or the local 14.00 userland dumps, with addresses.
* **[H] Confirmed hardware** — existing probe results in `research/hardware_results.md`
  and `host.log` (beacons P203–P212).
* **[P] Public documentation** — psdevwiki / consolemods pages describing the PS5
  filesystem, save data and capture layout. Used only to *name* consumers and mount
  relationships; not as exploit evidence, and not verified for 14.00.
* **[X] Hypothesis** — explicitly labelled.

The prior reports `research/subagent_sendfile_oob.md`,
`research/subagent_pagecache_weaponize.md` and `research/subagent_jail_consumers.md`
are assumed; this report only adds the media/save-specific consumer map and analysis.

---

## 1. The two file classes, as WebContent actually sees them

### 1.1 Jail root (hardware)

probe170/171/173/174 and probe207/211/212 established the jail tree **[H]**:

```
/                         . .. <random app dir> system_tmp dev user av_contents
/<random>                 common  common_ex
/<random>/common          font2 lib cert font
/<random>/common_ex       font2 lib
/system_tmp               AF_UNIX sockets only (redis.sock, GnmCompositor, ...)
/user                     system home
/user/system              webkit
/user/system/webkit       shell webbrowser      (open denied: -1)
/user/home                . .. 146b556f          (one 8-hex user id)
/av_contents              . .. photo sdr extra video
```

Evidence: `host.log` P207 (line 41161), P211 (line 41596), P212 (line 41669) **[H]**.
`/av_contents` is the only one of the two classes that WebContent has *opened and
listed* (84 bytes of dirents). `/user/home/146b556f` has been listed at the parent
level only; nothing below it has been opened yet **[H]**.

`/av_contents` is not a name the kernel knows: the kernel image contains **no**
`av_contents` literal, and it also contains no `/user/home` literal **[L]**. Both are
created/mounted by the privileged sandbox manager, so the kernel cannot name their
consumers — the consumer map must come from userland structure and behavior.

### 1.2 What the paths are

**[P] Public PS5 filesystem documentation** (psdevwiki `Filesystem`, `Save_Data`,
consolemods PS4/PS5 file tables) is consistent with the local listing and supplies the
missing semantics:

* `/user/av_contents` is the **capture store**: screenshots and video clips under a
  per-title directory, e.g. `/user/av_contents/photo/<TITLEID>/...`,
  `/user/av_contents/video/<TITLEID>/...`. On PS5 the Media Gallery app
  (`NPXS40140`, a system app) mounts it as read-only nullfs submounts:
  `user/av_contents/photo → .../av_contents/photo` flags `0x1005`, likewise `video`,
  `thumbnails`, `sdr`, plus a `content_tmp/NPXS40140` at `0x1004`. Other app sandboxes
  (system titles `NPXS40087`, `NPXS40142`, `NPXS40039`, ...) get the whole
  `user/av_contents` at `/av_contents` with flags `0x1004`. The flag meaning is
  inferred from FreeBSD `MNT_RDONLY = 0x1` and `MNT_NOEXEC = 0x4`: `0x1005` = read-only
  + noexec, `0x1004` = noexec (mount-level write allowed). This is an inference, not a
  quoted Sony definition; directory ownership/mode still decides what uid 1 may do
  (probe215, §6.1).
* `/user/home/<id>/savedata_prospero/<TITLEID>/` is PS5 save data; PS4 save data on
  PS5 is `/user/home/<id>/savedata/<TITLEID>/`. Both are PFS images
  (`sdimg_<name>`) plus the sealed key; the decrypted view is created only when the
  owning title mounts it, at `/mnt/pfs/savedata_<uid>_<titleid>_<name>` or
  `/mnt/sandbox/<titleid>/savedataX`.
* `sdr`/`extra` are the HDR/SDR companion outputs of the capture pipeline (a PS5 HDR
  screenshot is stored with an SDR companion; the exact extra container is not
  documented and does not matter here). Both are still compressed images.

The local 14.00 jail listing shows `photo sdr extra video` (no `thumbnails`,
no `content_tmp`), so the 14.00 source layout differs slightly from the documented
13.x one; the *class* (system-generated compressed captures) is the same **[P][X]**.

---

## 2. Consumer map

### 2.1 `/av_contents` — who writes, who reads

| role | process | evidence |
|---|---|---|
| **writer** | capture services (kernel service names `SceAvCapture`, `SceScreenShot`, `SceShareUtil`) invoked over the ipmi/mbus service bus; the gallery app's own edit/export writes `content_tmp/NPXS40140` | kernel service-name strings `SceAvCapture` `0xffffffff814e6479`, `SceScreenShot` `0xffffffff814a8dd0`, `SceShareUtil` `0xffffffff815a3a81` **[L]**; writer role and mount table **[P][X]** |
| **reader** | **Media Gallery app** (`NPXS40140`, system title), which mounts `photo`/`video`/`sdr`/`thumbnails` read-only and renders/plays them | psdevwiki mount table **[P]**; `system_ex/rnps` mount + `ReactNative.Modules.Vsh.MediaPlayer.Contents.dll.sprx` in `common_ex/lib` **[L/H]** |
| **reader (thumbnail surface)** | VSH shell / control-center "Recently created" card, which shows the newest capture | public PS5 UI behavior **[P]**; consumer identity not confirmed locally **[X]** |
| **reader (web)** | WebKit media stack for web content: `MediaPlayerPrivateRemote_*`, `GPUProcess_*`, `RemoteMediaPlayerManagerProxy_*` in `libSceNKWebKit` | **[L]** |
| **reader (browser jail)** | WebContent itself — `/av_contents` is in the jail and lists | P207 **[H]** |

Key point: `/av_contents` is a **nullfs view of the same `user/av_contents` source**
for every sandbox that mounts it. nullfs shares vnodes, hence shares the page cache.
So a page-cache edit made by WebContent **is** visible to the Media Gallery / VSH when
they read the same file — this is the one place where the CVE crosses a process
boundary on this console. That is a genuine finding, but see §4: the mutation cannot
be made parseable.

### 2.2 `/user/home/<id>` — who parses save files

| layer | what it does | evidence |
|---|---|---|
| `SceSaveData` ipmi/mbus command handler, `0xffffffff808fc8c0`..`0xffffffff808fd000` region; service-name compare at `0xffffffff808fcbb5` | reads a fixed **0x150-byte** command struct, validates `len <= 0x150` (`0x808fcb64`), a field `< 0x11` (`0x808fcb89`), a field `<= 0x100000` (`0x808fcba1`), and selects `0x18000` / `0xfc00` limits (`0x808fcbef`) before configuring save storage | **[L]** disassembly; string `SceSaveData` `0xffffffff8151fc51` |
| `m2storage_ctrl_create_savedata_snapshot` and the `m2storage_*` family | block-level snapshot/format/read-modify-write over `/dev/ntb0.savedata*` | strings `m2storage_ctrl_create_savedata_snapshot` `0xffffffff814e3ef0`, `/dev/ntb0.savedata` `0xffffffff815144d1` **[L]**; prior report function address `0xffffffff80bbcb80` **[L]** |
| PFS (`dpfs2`) | XTS-AES block encryption plus **per-block ICV / hash** (`check_block_icv`, `calcBlockICV`, `dpfs2_hash2chk_*`), root ICV, `sceSblPfsSaveDataUpdateAuthCode` | strings `ICV error !! error=%d` `0xffffffff81517dc5`, `verify error=0x%x->EICV!` `0xffffffff81557f43`, `Cryptographic integrity validation failed` `0xffffffff814c8afd`, `check_block_icv` `0xffffffff81502acc`, `sceSblPfsSaveDataUpdateAuthCode` `0xffffffff814b2de4` **[L]** |
| the **game** that owns the save | parses the decrypted save tree through its own mount | architecture **[P]**; same uid/sandbox class as any app **[L]** |

So the `SceSaveData` service **does not parse save file content**. It is a storage
gatekeeper: mount/unmount, snapshot, block I/O, auth-code update. The parser of a save
file is the game itself, and the PFS layer sits in between with cryptographic
integrity checking. There is no "privileged save parser" to attack.

### 2.3 Privilege comparison

| consumer | uid | authid/caps | sandbox breadth | more privileged than WebContent? |
|---|---|---|---|---|
| WebContent | 1 | system-family set matched by `0xffffffff80811260`, but no system authid; `cred+0x83` bit 7 clear; caps do not include `0x2ab/0x2ad/0x2ae/0x2af` | the jail in §1.1 | — |
| Media Gallery (`NPXS40140`) | 1 (apps) | system-title app authid **[X]** | `user/av_contents` (ro), `system_ex/rnps`, USB, media stack | **yes, in sandbox breadth** — separate app sandbox with the capture store and media libraries |
| VSH shell (thumbnail card) | 1 | VSH/system authids; the RCMgr gate `0x4800000000010003` lives in this family | full VSH namespace | **yes** — but whether it decodes captures in-process is unconfirmed **[X]** |
| `SceSaveData` service | system | ipmi/mbus service authids | block devices, PFS | yes — but it is not a parser |
| game (save consumer) | 1 | own title authid | own title sandbox + save mount | no — same class as an app |

The authid model (uid 1, Sony authid at `cred+0x58`, caps at `cred+0x60`, type flags
in `cred+0x68/0x6f/0x80/0x82/0x83`) is taken from
`research/subagent_jail_consumers.md` §1–1.6 **[L]**. `cred+0x83` bit 7
(`0xffffffff80811640`) is the `libkernel_sys` selector; WebContent does not have it.

**Answer to question 1:** the media path's parser is a userland media/gallery
component in a *different, broader* app sandbox (and possibly the VSH for thumbnails);
the save path's parser is the owning game (same privilege), while the system
`SceSaveData` process only manages encrypted storage.

---

## 3. What parsers are actually available to analyse locally

### 3.1 The local dump set is too small for this question

All local 14.00 userland binaries:

```
dump/kernel_1400/kernel_1400.elf   47,651,880
dump/libSceNKWebKit.sprx           60,177,424  (decrypted ELF, base 0)
dump/libSceLibcInternal.sprx        2,083,992
dump/libkernel_web.sprx               561,388
dump/libkernel_sys.sprx               592,588
dump/libkernel.sprx                   563,784
```

**[L]** (file listing). The capture/gallery and save consumers are not here:

* `libSceAvPlayer*.sprx`, `libSceBeisobmf.sprx` (the ISOBMFF/MP4 parser),
  `libSceVshJpeg/Png/WebP.sprx`, `libSceMediaFrameworkInterface.sprx`,
  `NKWebProcessMediaApp.self`, `ReactNative.Modules.Vsh.MediaPlayer.Contents.dll.sprx`
  are all **SELF** containers on the console. `libSceBeisobmf.sprx` and the
  `NKWebProcessMediaApp.self` were listed in the jail (P203, line 40815); the `Vsh*`
  libraries are named by the kernel loader table. probe205/206 confirmed the SELF magic
  `54 14 f5 ee 10 01 01 32` on the same `common[_ex]/lib` tree **[H][L]**.
* No `libSceBeisobmf`, `libSceAvPlayer` or `libSceVshJpeg` bytes exist anywhere in the
  repo **[L]** (`find` + `strings` returned nothing).

So the task's step 2 — "analyse its parser in the local dumps for a deterministic
bug" — **cannot be performed for the actual consumers**. There is no media demuxer,
no JPEG/PNG decoder, and no save parser in the local dump set. The only decrypted
engine we have is WebKit, and it delegates exactly these jobs:

* `libSceNKWebKit`'s import-name table (file offset ≈ `0x33bae6d`) lists
  `libSceVshJpeg.prx`, `libSceVshPng.prx`, `libSceVshWebP.prx`,
  `libSceVshFreeType`, `libSceVshHarfBuzz`, `libSceGLSlimVSH`, ... **[L]**.
* WebKit does not import `libSceBeisobmf`, and its image path is fronted by
  `org.webkit.ImageDecoder` over the Sony libraries. WebKit's media playback is
  out-of-process (`MediaPlayerPrivateRemote_*`,
  `RemoteMediaPlayerManagerProxy_CreateMediaPlayer`, `GPUConnectionToWebProcess_*`,
  `GPUProcess_*`, `/app0/WebProcess.self`) **[L]**, so the demuxer/decoder for web
  media lives in the browser's remote media/GPU process, not in WebContent; it is also
  driven by attacker bytes and is therefore not a new reachability surface.

Kernel rodata confirms the media stack is userland and loadable at four privilege
tiers **[L]**:

```
/common/lib/libSceMediaFrameworkInterface.sprx      0xffffffff8151c468
/common_ex/lib/libSceMediaFrameworkInterface.sprx   0xffffffff81565d4d
/priv/lib/libSceMediaFrameworkInterface.sprx        0xffffffff8159b223
/priv_ex/lib/libSceMediaFrameworkInterface.sprx     0xffffffff815cfc56
/common_ex/lib/libSceVshJpeg.sprx                   0xffffffff81565d7d
/common/lib/libSceAvSetting.sprx                    0xffffffff815daaa7
```

The `priv_ex` copy shows there is a privileged *client* of the media framework
interface. It does **not** prove that a privileged *service* parses media file
content; that remains the one open question in this lane (§6.4) **[X]**.

### 3.2 The one locally analysable media-adjacent parser is same-privilege

`libSceNKWebKit` is the WebKit engine that runs in WebContent and in the browser's
other processes. If it contained a JPEG/MP4 parser, that parser would be reachable
from a web page at WebContent privilege with fully attacker-controlled bytes. It
does not contain one: it calls the Sony decoder libraries. Therefore:

> A bug in `libSceVshJpeg/Png/WebP`, `libSceAvPlayer` or `libSceBeisobmf` is **not a
> new primitive**: WebContent already feeds the same decoder libraries arbitrary
> attacker-authored bytes. That is certain for the image decoders (the import table
> proves `libSceVshJpeg/Png/WebP` are linked, and no `libjpeg`/`libpng` symbol strings
> are present in the module), and it holds for video because WebKit's media playback
> runs out-of-process in the browser and is driven by the page's
> `<video>`/`MediaSource` bytes. The page-cache deletion would add a *different victim
> process*, not new reachability into the parser.

That distinction matters: for the page-cache route to be worth anything, the target
consumer must use a parser that WebContent *cannot* feed arbitrary bytes to. No such
consumer has been identified.

---

## 4. What a 1-byte deletion can actually do to a media/save file

### 4.1 The reachable edit set (recap, made precise)

From `research/subagent_pagecache_weaponize.md` §1–2 **[L/H]**: the carrier mbuf is one
16 KiB page piece ending at `E = min(segment_end, page_end, file_end)`; the write is

```
file[T+i] = file[T+i+1]   for i = 0 .. L-1
L = E - T - 1
```

with `L = 1` (a clean single-byte edit) **iff `E = T + 2`**. For a file of size `F`:

* on any non-final 16 KiB page where the TCP segment also ends on the page boundary
  (`E = page_end`), the clean edit is only at `T = 0x3ffe + 0x4000*k`, writing
  `file[T] := file[T+1]`;
* on the final page (`E = F`), the clean edit is only at `T = F-2`;
* a segment boundary landing exactly at `T+1` gives `L = 0` (no edit) — a
  per-connection coincidence to retry, as in the prior report;
* for every other `T`, `L > 1`: the whole window `[T, E)` shifts left by one and its
  last byte is duplicated. The file loses a byte and up to 16 KiB of content moves.

A right shift, an insertion, or a chosen byte value is impossible with any argument
combination (§2.5 of that report). The written value is always the current right
neighbour.

### 4.2 Why this cannot hit a structural field in a capture

Capture files are compressed containers:

| format | structural bytes | where the page-boundary edits land |
|---|---|---|
| PNG screenshot | `89 50 4e 47`, IHDR at `0x08..0x21`, chunk lengths/CRCs throughout | `0x3ffe/0x7ffe/...` fall inside IDAT (deflate) payload; `F-2` is inside the IEND CRC |
| JPEG screenshot | `FF D8`, SOI/APP/DQT/SOF/DHT/SOS markers in the first ~1 KiB, entropy data after SOS | page boundaries fall inside entropy-coded scan data; `F-2` is `FF D9` EOI area |
| MP4/WebM clip | `ftyp`/`moov` boxes near the head (or `moov` at the tail), `mdat` payload | page boundaries fall in `mdat` or in the middle of a `moov` sub-box; `F-2` is box payload |
| PFS save image | superblock first block, inode/dirent blocks, XTS-encrypted data blocks with ICV | page boundary `0x3ffe` is inside the plaintext first block; other boundaries are inside encrypted blocks |

The clean edit positions are fixed by the **page grid and the file size**, not by the
attacker. In a system-generated capture the attacker cannot choose where they fall,
and in practice they do not coincide with the signature/IHDR/SOF/moov fields (those
sit at the head of the file, not at a 16 KiB boundary or `F-2`). So a clean edit can
only change a byte of compressed payload.

The consequences of changing one payload byte / shifting the tail are deterministic
*failures*, not exploitable states:

* PNG: deflate stream + Adler-32 and per-chunk CRC → decode error (`L>1` almost
  always, `L=1` on IEND CRC only).
* JPEG: entropy-coded bitstream desynchronises; a `L=1` duplicate in the scan data is
  a coefficient change, not a length/metadata change; the decoder cannot be steered
  into an OOB by one coefficient.
* MP4/WebM: a `L=1` byte in `mdat` is a corrupt frame; a shift breaks the box size
  chain and the demuxer rejects the file. The structural size fields are not at the
  reachable offsets.
* PFS: any ciphertext bit flip fails the block ICV (`EICV`). `0x3ffe` is inside the
  plaintext first block (PFS encrypts from the second block), but it is not in any
  known structural field at the head of the superblock; whether it is padding or inode
  data depends on the image, and no consumer field is known there.

### 4.3 The "chosen byte" channel, and why it does not rescue the idea

If the attacker can *author* the file (e.g. a capture taken of a rendered page, or a
user-supplied media file), they can pad/arrange it so a chosen byte pair `(b, b')`
sits at a page boundary, and the edit writes `b'` over `b`. That widens the value
channel from "neighbour" to "chosen pair at a fixed grid". It still writes **one**
existing byte over its neighbour; it does not create `±1`, insert, or reorder. And if
the attacker can author the file, they could have written the malformed bytes
directly — the CVE is then redundant. The only case where the CVE is *not* redundant
is a file the attacker cannot author (a system capture), where the attacker also
cannot choose the alignment. The two cases exclude each other:

> **Redundancy lemma.** For any media/save file the attacker can write, a malformed
> file is already possible → the deletion primitive adds nothing. For any file the
> attacker cannot write, the attacker does not control the layout → the deletion
> cannot place a chosen value in a chosen structural field.

This is the core reason the media route cannot be turned into a parser exploit.

### 4.4 Format-level conclusion

There is **no deterministic length/offset/table field** in a capture or save file that
a page-cache deletion can reach in a parseable state. The only reachable
single-byte edits are in compressed payload (captures) or encrypted/integrity-checked
blocks (saves). A `L>1` shift is detected by CRC/zlib/box-size/ICV. Consequently there
is nothing for a parser bug to consume.

---

## 5. Feasibility scorecard

| requirement | media route | save route |
|---|---|---|
| WebContent can read the file | **yes** at `/av_contents` (parent listed); file-level read not yet probed **[H/X]** | unproven; `/user/home` listed, no descent yet **[H]** |
| shared vnode/page cache with a privileged consumer | **yes** (nullfs `user/av_contents`, same source) **[P][X]** | no — decrypted save mount is per-title and outside the jail **[P]** |
| file is plaintext at the readable path | yes (PNG/JPEG/MP4/WebM) | **no** — raw PFS image is encrypted **[P][L]** |
| consumer parses file content | yes (gallery/VSH decoders) | game only; service is storage |
| consumer more privileged than WebContent | **yes, in sandbox breadth** (system app) | no (game = app class); service ≠ parser |
| parser present in local dumps | **no** (SELF, absent) | **no** (PFS in kernel; save parser in game) |
| primitive can reach a structural field | **no** (§4) | **no** (§4; ICV) |
| bug triggers from the mutation reachable | no evidence | no evidence; ICV rejects |
| leads toward the RCMgr debug key | no (gallery cred, not RCMgr) | no |

**Feasibility: NOT DEMONSTRATED, and structurally blocked.** The media route has a real
cross-process channel but no usable mutation and no local parser; the save route fails
before the parser because the readable artifact is encrypted and integrity-checked.

This is a negative result, not a "hard but possible" result. The missing ingredients
are not incremental: they are (a) a non-shared parser in a privileged consumer,
(b) a bug reachable from a *one-byte neighbour duplicate / tail shift*, and
(c) a way for the attacker to place that byte at a page boundary. All three would have
to be shown, and (b) contradicts the design of the checked formats.

---

## 6. What would have to be true — falsification probes and a conditional plan

The honest deliverable is a *falsification* plan, not an exploit chain. These probes
are read-only and touch no system file.

### 6.1 probe215 — media/save inventory (read-only)

Rounds (same harness shape as probe207/211, `randomized_path` first, fd from the
open itself, `getdents`/`fstat`/`read`):

1. `open("/av_contents/photo", O_RDONLY|O_DIRECTORY)` → `getdents`; repeat for
   `/av_contents/video`, `/av_contents/sdr`, `/av_contents/extra`.
2. For the first regular entry (directory entries are `u32 ino / u16 reclen / u8 type /
   u8 namlen / name`, `d_type 8` = file): descend up to 2 directory levels to a file
   (the documented layout is `/av_contents/photo/<TITLEID>/<folder>/<file>`), then
   `open O_RDONLY`, `fstat` (0x78 bytes), `read` 0x20 bytes, `lseek(SEEK_END)` for
   size, `close`. Record the magic: `89 50 4e 47` (PNG), `ff d8 ff` (JPEG),
   `....ftyp` (MP4), `1a 45 df a3` (WebM).
3. `fstat` the `photo`/`video` directory itself and decode `st_mode`/`st_uid`/`st_gid`
   (FreeBSD layout: `st_dev` 0x00, `st_ino` 0x08, `st_nlink` 0x10, `st_mode` 0x18,
   `st_uid` 0x1c, `st_gid` 0x20 — confirm against the raw 0x78 buffer before trusting
   it). Compare the mode/owner with uid 1.
4. Writability test **without writing**: `open(<existing capture>, O_WRONLY)` and
   immediately `close`. `EROFS` ⇒ mount read-only; `EACCES` ⇒ permissions block;
   success ⇒ the store is writable by WebContent (see 6.3 — this is the important
   result). Do **not** `O_CREAT`.
5. `open("/user/home", O_DIRECTORY)` → `getdents`; then
   `/user/home/<id>` → `getdents`; then `savedata_prospero` → `getdents`. `fstat` and
   `read` 0x20 bytes of one file; expect encrypted/high-entropy data, no `sce_sys`
   names. Record `EACCES/EPERM/ENOENT` per level.
6. `open("/av_contents", O_RDONLY|O_DIRECTORY)` → `fstat` → `st_dev`. Compare with
   `/user` and `/` to confirm the nullfs mount identity (the P204 inode/dev method).

Success criteria and interpretation:

* capture file readable + `st_dev` matching the documented `user/av_contents` source +
  `O_WRONLY` denied → page-cache channel exists, but §4 still applies;
* `O_WRONLY` **succeeds** → stop this lane and report a *direct* media-injection
  finding: WebContent can author a file consumed by a system app. That is independent
  of CVE-2026-127748 and strictly more useful;
* `/user/home/<id>` not descendable or files encrypted → save lane confirmed closed.

### 6.2 If a capture is readable and the page-cache channel is confirmed

The only remaining experiment is the `L=1` edit itself on a **non-critical** capture
(a user-approved screenshot), at `T = filesize-2` (small file) or `T = 0x3ffe`
(first page), followed by a fresh read-back and a gallery open. Expected: image
corruption / decode error / no visible effect. Record the consumer's behaviour. This
is a *consumer-coherence* test (does the gallery see the edit?), not an exploit.

The sendfile/OOB sequence is the confirmed one from
`research/subagent_pagecache_weaponize.md` §5.1/§5.4 (probe199/200 shape): same socket
pair, `sendfile` from the capture fd at `X = T - s0` (or `X = 0`, `P = s0 - T`),
`S = s0 + 0x10000`, `F + Q = S - P`, `send(OOB)` after the sendfile, drain with a small
receive window. Rollback is a reboot/page eviction; captures are regenerable.

### 6.3 If the store is writable — the more important lane

A writable `/av_contents` would mean WebContent can place an arbitrary PNG/JPEG/MP4
where the Media Gallery (a system app) parses it. That is a direct, deterministic
attack surface requiring no CVE. It must be tested (6.1 step 4) before any further
page-cache work. This report does **not** claim it is true — the mount flags `0x1004`
vs `0x1005` in public documentation only say the *mount* is not read-only; the BFS
directory ownership/mode is the deciding factor, and the jail listing alone cannot
show it.

### 6.4 The one unresolved privileged-consumer hypothesis

`/priv_ex/lib/libSceMediaFrameworkInterface.sprx` suggests a privileged client of a
media framework service. If (and only if) that service parses media file **content**
(not just session control) and reads a file class WebContent can address, the lane
would need re-opening. To falsify cheaply: list `/priv_ex` from the jail (expected
`ENOENT/EPERM`), and check whether `libSceMediaFrameworkInterface` is imported by the
VSH/gallery SELF (requires a decrypted dump, which we do not have). Until then this is
a hypothesis with no supporting bytes.

---

## 7. Negative result — summary and recommendation

1. **Consumer map.** `/av_contents` is the shared PS5 capture store (nullfs), written
   by the capture services and read by the Media Gallery system app and (probably) the
   VSH thumbnail card; WebContent can list it and shares its page cache. `/user/home`
   holds block-encrypted PFS save images; the only parser is the owning game, and the
   `SceSaveData` service is a storage manager, not a file parser.
2. **Privilege.** The gallery/VSH consumers are broader-sandbox system-app processes
   (more privileged than WebContent); the save consumer is a same-class app.
3. **Parser analysis.** The actual parsers (`libSceVshJpeg/Png/WebP`,
   `libSceAvPlayer`, `libSceBeisobmf`, the gallery media stack) are SELF containers
   that are not in the local dumps. The only decrypted engine, `libSceNKWebKit`,
   links those decoders and runs media out-of-process; it offers no new privileged
   demuxer. A bug in those libraries would already be reachable from WebContent with
   arbitrary bytes, so it would not be a new primitive.
4. **Primitive vs format.** The deletion can only produce a clean single-byte edit at
   `0x3ffe + 0x4000k` or `filesize-2`. In a system-generated capture those positions
   fall in compressed payload, not in the head's signature/IHDR/SOF/moov fields; every
   other target shifts up to 16 KiB and is rejected by CRC/zlib/box-size/PFS-ICV.
   There is no deterministic length/offset bug for it to drive.
5. **Verdict.** The media/save route is a **dead end** for code execution in a more
   privileged process. The strongest true statement is the cross-process coherence
   channel on `/av_contents`; it is a data-corruption primitive (image/clip DoS), not
   an escalation.

**Recommendation.** Do not spend boots on a media/save parser exploit from this
primitive. Run probe215 once, mainly to settle (a) whether captures are readable and
(b) whether `/av_contents` is writable; a "writable" answer is a different and more
serious bug and should take priority. Otherwise close the lane and keep the page-cache
primitive classified as a same-jail, data-only edit.

---

## 8. References / local artefacts

* `research/subagent_sendfile_oob.md` — CVE-2026-127748, `tcp_pulloutofband`
  `0xffffffff809eb210`, `bcopy` `0xffffffff80461810`, `vn_sendfile`
  `0xffffffff80a413e0`, probe198 design.
* `research/subagent_pagecache_weaponize.md` — `L = E-T-1`, clean edit at
  `page_end-2`, NUL-merge recipe, probe199/200.
* `research/subagent_jail_consumers.md` — uid/authid/caps model, `m2bfs_lookup`
  `0xffffffff80d4c0b9`, jail tree, save-data negative.
* `research/pivot_findings.md` — probe203–212 results; SELF magic; denied
  `/user/system/webkit`.
* `host.log` — P203 (line 40815, `common_ex/lib` listing incl. `libSceAvPlayer`,
  `libSceBeisobmf`, `NKWebProcessMediaApp.self`,
  `ReactNative.Modules.Vsh.MediaPlayer.Contents.dll.sprx`), P207 (41161, jail root),
  P211 (41596, `/user/home`), P212 (41669, `/user/system/webkit` denied).
* `document/en/ps5/src/poc/payload.probe207.js`, `payload.probe211.js`,
  `payload.probe212.js`, `payload.probe204.js` — path build, `getdents` parse, `fstat`
  shape reused by probe215.
* `dump/kernel_1400/kernel_1400.elf` **[L]** — `SceSaveData` handler
  `0xffffffff808fcbb5` / size checks `0x808fcb64`..`0x808fcbef`; PFS ICV strings
  `0xffffffff81517dc5`, `0xffffffff81557f43`, `0xffffffff814c8afd`,
  `0xffffffff81502acc`; `/dev/ntb0.savedata` `0xffffffff815144d1`;
  `m2storage_ctrl_create_savedata_snapshot` `0xffffffff814e3ef0`;
  `SceAvCapture` `0xffffffff814e6479`; `SceScreenShot` `0xffffffff814a8dd0`;
  media module paths `0xffffffff8151c468`, `0xffffffff81565d4d`,
  `0xffffffff8159b223`, `0xffffffff815cfc56`, `0xffffffff81565d7d`.
* `dump/libSceNKWebKit.sprx` **[L]** — import-name table (≈`0x33bae6d`:
  `libSceVshJpeg/Png/WebP`), `MediaPlayerPrivateRemote_*`, `GPUProcess_*`,
  `org.webkit.ImageDecoder`.
* Public documentation (consumer naming only, not exploit evidence):
  psdevwiki PS5 `Filesystem` (nullfs `user/av_contents` mounts, `NPXS40140` capture
  gallery layout), `Save_Data` (`savedata_prospero`, encrypted PFS, mounted paths),
  PS4 `PFS` (XTS, block ICV), PS4 `Save_Data` (`sdimg_*`, `param.sfo`, `icon0.png`);
  consolemods `Files_and_Directories` (`/user/av_contents` = screenshots/videos per
  title id).
