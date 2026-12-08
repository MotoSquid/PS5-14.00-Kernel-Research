# Peer-service / confused-deputy audit — PS5 14.00 `libSceNKWebKit.sprx`

**Target:** `dump/libSceNKWebKit.sprx` (retail 14.00, WebKit-7616.1.27.211.1,
60,177,424 bytes, plain ELF/SPRX). Read-only static work; no hardware, no
console, no commit/push/upload. Only this file was written.

**Scope:** the renderer → peer action layer: what a WebContent-controlled IPC
message makes `NKUIProcess` or `NKNetworkProcess` do on the renderer's behalf
(file open/read/write, fd, device, system-service call). The generic
`IPC::Decoder`/framing layer, the 0x8a bitmap/fd closures, the 0x6a3/0x9a0
native bridges and the class-0x18 blob path *decoder* were audited before and
are not re-litigated here; this report adds the peer-side **sink** and the
**validation** layer (including the new class 0x22 `NetworkStorageManager`
receiver, which no prior report covered).

---

## 0. Verdict (short)

**No renderer-reachable peer action crosses into a system tree, a device node,
or a system-service client.** The confused deputy is real but shallow:

1. **UIProcess (`NKUIProcess`) — closed.** A direct-call reachability sweep from
   all 149 `WebPageProxy` cases, both sync tables, all 20 `WebProcessProxy`
   cases, the inspector, pasteboard, notification and speech receivers reaches
   **exactly one `open`: the fixed `open("/dev/urandom")` at `0x10093b9`**, and
   **zero** `FileSystem::openFile`, `rename`, `unlink`, `mkdir`, `ftruncate` or
   device `ioctl`. There is no message field that becomes a path for a peer-side
   `open`. Every path-like field (`RunOpenPanel`, inspector `Save` /
   `RevealFileExternally` / `OpenURLExternally`) is handed to a **UI-client
   vtable callback** (`0x40bb60 → 0x789f40`, `0x40a850 → 0x819c20`), i.e. code
   in the browser app, not in this module.
2. **NetworkProcess — one read primitive, no write primitive.** The only
   renderer-supplied path that reaches a peer `open` is the file-backed blob
   path (`0xb1`/`0xb2`). `0xb1` carries **no** sandbox-extension field at all;
   `0xb2`'s extension is a `String` token and the PS5 `SandboxExtension` layer
   has **no implementation or import** (no `sandbox*` symbol, no sandbox
   syscall in `libkernel_web`). The stored path is later opened **read-only**
   (`mode = 0`) by the `BlobData` file-item reader at `0x6c4f91` →
   `FileSystem::openFile 0x39b860`, after only an existence check. That is an
   arbitrary **read** in `NKNetworkProcess` — a disclosure/oracle, not a write.
3. **The one promising write surface is validated server-side.** The newly
   mapped `NetworkStorageManager` receiver (class **0x22**, dispatcher
   `0x4f6ba4`, ids `0x195..0x1d0`) implements the Origin-Private-File-System:
   `GetFileHandle`, `GetDirectoryHandle`, `GetFile`, `CreateSyncAccessHandle`,
   `Move`, `RemoveEntry`, `Resolve`, … in the network process, and these reach
   `O_RDWR|O_CREAT` opens (`0x6ca7e1`) and `FileSystem::move`/`rename`
   (`0x6cb489`, `0x106461`). **However**, every name-taking handler first calls
   `0x6cabc0`, which rejects empty, `"."`, `".."`, and **any `'/'`** (both
   UTF-16 and Latin-1 loops). Path traversal via the OPFS name is closed at the
   receiver. The residual effect is attacker data written inside the network
   process's own storage root, not a system-tree write.
4. **No system-service clients are linked.** The import table resolves to 16
   named `.prx` libraries (plus the `Nt*`-named groups): `libSceGLSlimVSH`, `libSceIcu`, `libSceNKWebKitRequirements`,
   `libSceLibreSsl3`, `libSceVshFreeType/HarfBuzz/Jpeg/Png/WebP`,
   `libScePosixForWebKit`, `libSceSysmodule`, `libSceLibcInternal`,
   `libkernel(_web)`, `libcurl`, `libcairo`, `libfontconfig`, plus the NID-named
   `Nt*` groups. There is **no** `libSceSystemService`, `libSceRegMgr`,
   `libSceIpmi`, `libSceSysCore`, `libSceShellUI`, `libSceNotification`,
   `libSceAppContent`, `libSceSaveData` or `libSceMediaFramework` import and no
   such string in the module. The UI-side "permission" messages are UI-client
   callbacks, not service calls from this binary.

**Bottom line:** the top candidate is a **read-only file disclosure in
NKNetworkProcess via a file-backed blob path** (PROVEN sink + no validation;
reachability of the load path INFERRED because it is dispatched through a
virtual `NetworkResourceLoader` call). It is not kernel R/W and not a write.
The strongest *new* negative is that OPFS names are validated in the network
process, so the class-0x22 file write surface is not a traversal primitive.

---

## 1. Binary facts re-derived (this pass)

### 1.1 LOAD → file mapping (`readelf -lW`)

| LOAD | VA range | file | Δ |
|---|---|---|---|
| 0 (E) | `0x0 .. 0x2adc66e` | `0x4000 ..` | `file = VA + 0x4000` |
| 1 (R) | `0x2ae0000 .. 0x3133d70` | `0x2ae4000 ..` | `+0x4000` |
| 2 (RW) | `0x3134000 .. 0x3354908` | `0x3138000 ..` | `+0x4000` |
| 3 (RW) | `0x3358000 .. 0x33690b0` | `0x335c000 ..` | `+0x4000` |
| 4 (str/reloc) | `0x33939f0 .. 0x3987bb0` | `0x336f9f0 ..` | `-0x24000` |

Wire table `0x325f5b0` is file `0x32635b0`; relocations `0x3457080`; dynsym
`0x33defa8`; dynstr `0x33939f0`; JMPREL `0x344fc88` (1237 entries, 24 bytes).

### 1.2 Wire table

2499 records, 16 bytes: `+0 u64 name`, `+8 u16 receiver_class`, `+9 u8 flags`
(bit0 = sync), `+0xa u16 zero`. Name pointers are `R_X86_64_RELATIVE` addends
(2499 relocations in the table range). Record index **is** the wire ID.

Verified receiver classes (first id … count, dispatcher, table):

| class | object | ids | dispatcher | table |
|---|---|---|---|---|
| 0x18 | `NetworkConnectionToWebProcess` | `0x95..0xc8` (52) | `0x4c3974` | `0x3020a8c` |
| 0x118 | same, sync | `0x90d..0x916` (10) | `0x4cbc38` | `0x3020b5c` |
| 0x8a | `WebPageProxy` | `0x52a..0x5bb` + `0x527..0x529` | `0x5087e0` | `0x3021398` / `0x30215e0` |
| 0x18a | `WebPageProxy` sync | `0x98f..0x9b0` | `0x5187d9` | `0x3021810` |
| 0x90 | `WebProcessProxy` | `0x6a5..0x6b8` (20) | `0x52d542` | `0x30218c0` |
| 0x1c | `NetworkProcessConnection` | `0xcf..0xd5` | `0x5515e9` | `0x3021c9c` |
| 0x1d | `NetworkProcessProxy` | `0xd6..0xff` | `0x534766` | `0x30219a4` |
| 0x22 | **`NetworkStorageManager`** | `0x195..0x1d0` (60) | **`0x4f6ba4`** | **`0x3020fd4`** |
| 0x85 | `WebInspectorUIProxy` | `0x4e2..0x4fe` | `0x532d46` | `0x3021930` |
| 0x8b | `WebPasteboardProxy` | `0x6a0..0x6a1` | direct compare | — |
| 0x18b | `WebPasteboardProxy` sync | `0x9b2..0x9bb` | `0x52a0fa` | `0x3021898` |
| 0x23 | `NotificationManagerMessageHandler` | `0x1d1..0x1d6` | `0x505473` | `0x3021344` |
| 0x89 | `WebPage` (web side) | `0x5bc..0x69e` | `0x5587fa` | `0x3021d58` |
| 0x8e | `WebProcess` (web side) | `0x6b9..0x6f9` | `0x53fd82` | `0x3021a4c` |

Class 0x22 was missed by the earlier "standard `[rdx+0x32]`" scan because the
generated dispatcher reads the name from `r14` (the decoder register), not
`rdx`:

```
4f6ba4  41 0f b7 46 32        movzx eax, word [r14+0x32]
4f6ba9  8d 88 6b fe ff ff     lea   ecx, [rax-0x195]
4f6baf  83 f9 3b              cmp   ecx, 0x3b
4f6bb2  77 68                 ja    default
4f6bb4  48 8d 15 19 a4 b2 02  lea   rdx, [rip+0x2b2a419]   ; 0x3020fd4
4f6bbb  48 63 0c 8a           movsxd rcx, [rdx+rcx*4]
4f6bbf  48 01 d1              add   rcx, rdx
4f6bc2  ff e1                 jmp   rcx
```

### 1.3 Import set / libraries

1237 `R_X86_64_JUMP_SLOT` imports, all resolve. The module's `.dynstr` names
exactly these libraries (`.prx` names plus NID-named `Nt*` groups):

```
libSceGLSlimVSH  libSceIcu  libSceNKWebKitRequirements  libSceLibreSsl3
libSceVshFreeType  libSceVshHarfBuzz  libSceVshJpeg  libSceVshPng  libSceVshWebP
libScePosixForWebKit  libSceSysmodule  libSceLibcInternal  libkernel(_web)
libcurl  libcairo  libfontconfig  Nt7Cij4dVU4#N#O  Nt-NqCbSe9c#Q#A ...
```

No system-service library name and no `sceSystemService*`/`sceRegMgr*`/
`sceNotification*`/`sceAppContent*`/`sceSaveData*`/`sceMediaFramework*`/
`sceShellUI*`/`sceIpmi*`/`sceSysCore*` string exists in the file. `libSceSysmodule`
is imported (module preloading), but no privileged service is named or reached.

### 1.4 The module's whole file-I/O surface

Resolving the `libkernel_web` syscall stubs to WebKit PLT entries gives:

| op | PLT stub | call sites | context |
|---|---|---|---|
| `open` | `0x2ad9140` | **3** | `0x39b8de` (`FileSystem::openFile 0x39b860`), `0x10093b9`, `0x2ab0fe9` |
| `stat` | `0x2ad7e80` | 6 | `0x314170`, `0x39e758` (`0x39e710` stat/time helper), `0x6b866f`, `0x6bb01c`, `0x6bc0c3`, `0x6bc642` |
| `fstat` | `0x2ad8e20` | 5 | `0xdd855`, `0x173b31`, `0x2122a1`, `0x340b08`, `0x38bddc` |
| `rename` | `0x2ad93b0` | **1** | `0x106461` (`FileSystem::move 0x106400`) |
| `ftruncate` | `0x2ad79e0` | — | used by `FileStream`/mapped-file helpers |
| `read`/`write` | `0x2ad78a0` / `0x2ad7900` | many | buffered I/O |

There is **no `ioctl`, `unlink`, `mkdir`, `rmdir`, `chdir`, `opendir` or
`symlink` import** from `libkernel_web` in this build. The only path-consuming
generic function is `FileSystem::openFile` (`0x39b860`):

```
39b89d  test rdi,rdi / je fail          ; String non-null
39b8a2  cmp r15d,1  / eax = 0x601       ; mode 1 = O_WRONLY|O_CREAT|O_TRUNC
39b8b9  cmp r15d,2  / ecx = 0x202       ; mode 2 = O_RDWR|O_CREAT
39b8d8  add rdi,0x10                    ; &String buffer
39b8de  call 0x2ad9140                  ; open(path, flags, 0600)
```

The function does **no** prefixing, `realpath`, allow-list or extension check;
it converts the `WTF::String` at `0x74990` and opens it. Therefore every
renderer-path primitive in this module must be judged by *which caller* passes
which `String` to `0x39b860`.

---

## 2. Peer-action model as verified

### 2.1 Direction of classes

* Renderer can address: **0x18/0x118** (`NetworkConnectionToWebProcess` →
  network process), **0x8a/0x18a** (`WebPageProxy` → UI process),
  **0x90** (`WebProcessProxy` → UI), **0x85** (`WebInspectorUIProxy` → UI),
  **0x8b/0x18b** (`WebPasteboardProxy` → UI), **0x23** (notifications → UI),
  **0x73** (speech → UI), **0x78** (automation → UI), **0x7b**
  (`WebCookieManager` → UI), **0x7e** (`WebFullScreenManagerProxy` → UI), and
  **0x22** (`NetworkStorageManager` → network process, on the storage
  connection).
* UI→network only: **0x1b** (`NetworkProcess`), **0x1c**
  (`NetworkProcessConnection`), **0x1d** (`NetworkProcessProxy`, UI side).
* UI→web only: **0x89** (`WebPage`), **0x8e** (`WebProcess`).
* No dispatcher exists for **0x9** GPU, **0x44/0x13e/0x13f/0x144** remote
  graphics/GPU, **0x4d/0x14d** remote media, **0x15** media player, **0x5e**
  rendering backend, **0x24/0x25** XR, **0x36..0x43** remote CDM/media. Those
  classes exist in the shared wire table but have no receiver in this image
  (prior result, re-confirmed by the dispatcher scan). Mock-capture
  (`GPUConnectionToWebProcess_EnableMockMediaSource`) is therefore dead.

### 2.2 Which peers touch the filesystem

Direct-call reachability (block BFS over `call rel32`, following `jmp`/`jcc`
inside blocks, stopping at `ret`/`ud2`) from every renderer-class handler:

* **UIProcess classes:** the union reaches only `open@0x10093b9`. That site is
  `open("/dev/urandom", O_RDONLY)` (the RO string at `0x2fcd5a4`); it is reached
  incidentally through `RandomNumber`/hash seeding from many handlers, not from
  a message field. No `0x39b860`, no `0x106400`, no `ftruncate`.
* **NetworkProcess class 0x18/0x118:** reaches `0x39b860` only through the
  cookie-jar lazy open (`DeleteCookie 0x9e`, `SetRawCookie 0xc0`) and through
  `open@0x10093b9`. The cookie DB path is the network session's fixed storage
  path, not a message string.
* **NetworkProcess class 0x22:** reaches `0x39b860` (create/read), `0x106400`
  (move), and the storage-root helpers (see §4).

### 2.3 The `SandboxExtension` layer

`SandboxExtension` has **no symbol and no implementation import** in this
module: dynstr contains only the demangled IPC signature
`void WebKit::WebPageProxy::maybeInitializeSandboxExtensionHandle(...)`; there
is no `sandbox_extension_consume`, no `sandbox_init`, no `sandbox` syscall in
`libkernel_web`, and no path/token parsing code. On this non-Cocoa build the
handle is at most an opaque `String` that cannot authorize anything at the
peer. The peer's jail is the only gate.

---

## 3. Ranked candidates

| R | wire | handler | renderer field | peer sink | validation | effect | conf. |
|---|---|---|---|---|---|---|---|
| 1 | `0x18`/`0xb1` `RegisterInternalBlobURLOptionallyFileBacked` | `0x4c7c60` → `0x5d9c10` | `fileBackedPath` (`String`) | `BlobData` file item → `FileSystem::openFile(0x39b860, mode 0)` at `0x6c4f91` | **none**: 2×URL + 2×String, no extension field, no allow-list, no path prefix | arbitrary **read** in NKNetworkProcess; bytes served to renderer as blob | sink PROVEN / reach INFERRED |
| 2 | `0x18`/`0xb2` `RegisterInternalFileBlobURL` | `0x4c6f80` → `0x5d9850` | `path` (2nd String) + `replacementPath` (3rd) | same blob sink | 3 Strings; if a token is present it is an unimplemented `SandboxExtension` | same as #1, slightly weaker (token-shaped, but no enforcement) | sink PROVEN / reach INFERRED |
| 3 | `0x22`/`0x1bd` `NetworkStorageManager_GetFileHandle` (and 0x1bb/0x1be/0x1ab/0x1c3/0x1ca) | `0x4f7cd0`, `0x4f7438`, `0x4f7c79`, `0x4f6fd6`, `0x4f77c6`, `0x4f7d49` | OPFS `name` (+ origin) | `O_RDWR\|O_CREAT` at `0x6ca7e1`; `rename` at `0x6cb489/0x106461`; origin-marker `open`/stat at `0x6e682d/0x6e689d` | **PROVEN server-side**: `0x6cabc0` rejects `""`, `"."`, `".."`, `'/'` (UTF-8 + UTF-16) | attacker data write **inside the network process storage root**; no traversal into a system tree | validation PROVEN |
| 4 | `0x8a`/`0x597` `RunOpenPanel` | `0x508e53` → `0x50acf0` → `0x789f40` | `FileChooserParameters` (MIME lists, bools, directory URL); **no file path** | UI-client vtable (browser app) | no gesture check in the handler | silent file-chooser popup; user-chosen paths then flow UI→web | no peer FS sink |
| 5 | `0x85`/`0x4f2` `RevealFileExternally`, `0x4f3` `Save`, `0x4ee` `OpenURLExternally` | `0x532df4`, `0x5331dd`, `0x532f5f` → `0x819c20` | `String` path/URL | UI-client vtable (inspector client) | none in module | path is disclosed to app code; no `open` here; the 0x85 receiver exists but is only registered when the inspector is enabled | low (not a module sink) |
| 6 | `0x90`/`0x6a5` `CreateSpeechRecognitionServer` | `0x52d564` | server parameters | UI-client / audio device path in the app | no memory check, no service import | gated-device *use* only if the browser implements it; not a filesystem primitive | low |
| 7 | `0x18`/`0xc2` `StartDownload`, `0x9a` `ConvertMainResourceLoadToDownload` | `0x4c3fdb`, `0x4c3e3b` | request + suggested filename | destination chosen by UI client; write happens later in `NetworkProcess_DownloadRequest` (UI→net) | no renderer path | no renderer-controlled path | closed |
| 8 | `0x18`/`0xbb` `ScheduleResourceLoad`, `0x914` `PerformSynchronousLoad` | `0x4c411f`, `0x4cc06c` | `NetworkResourceLoadParameters` (URL, body) | `NetworkResourceLoader` | closure reaches **only** `/dev/urandom`; no `FileSystem::openFile` | no `file://` peer read found | closed (direct calls) |

---

## 4. Candidate 1 — file-backed blob path → network-process read

### 4.1 The message and its fields (PROVEN)

`0xb1 NetworkConnectionToWebProcess_RegisterInternalBlobURLOptionallyFileBacked`
is case `0x4c40ff` of the class-0x18 dispatcher (`0x95..0xc8`, table
`0x3020a8c`):

```
4c40ff  48 89 d7              mov rdi, rdx        ; decoder
4c4102  48 89 de              mov rsi, rbx        ; connection
4c4105  e8 56 3b 00 00        call 0x4c7c60
```

`0x4c7c60` decodes exactly four fields:

```
4c7c93  call 0x584910        ; URL       -> [rbp-0xb0]
4c7cac  call 0x584910        ; srcURL    -> [rbp-0x80]
4c7cc2  call 0x708410        ; String    -> [rbp-0x50]   fileBackedPath
4c7cd8  call 0x708410        ; String    -> [rbp-0x40]   contentType
4c7e46  call 0x406680        ; jmp 0x5d9c10 (blob registry)
```

There is **no `SandboxExtension` parameter** in the message, no URL-scheme
check, and no comparison of `fileBackedPath` against a root. `0x5d9c10`
(`NetworkProcess` blob registry entry) checks only that the URL, srcURL and
path Strings are non-empty (`cmp dword [rax+4],0` at `0x5d9c3e/0x5d9c57/
0x5d9c70`), finds/creates the session partition (`0x5f3310`, `0x5e0ed0`),
allocates a `0x38`-byte object (`0x325e70` at `0x5d9d1c`) and constructs it at
`0x7155f0` with the renderer Strings as arguments (vtable `0x31780b0`; no
extension payload is present on this build). The reference is inserted into the
URL→reference map at `0x285ff0` (`0x5d994b`). **Nothing opens, stats or resolves
the path here** — confirmed by the reachability sweep: the `0xb1` closure
contains no `0x39b860`.

`0xb2 RegisterInternalFileBlobURL` (case `0x4c410f` → `0x4c6f80`) decodes
`URL` + **three** `String`s (`0x4c6fb3/0x4c6fc9/0x4c6fdf/0x4c6ff5`) and calls
`0x5d9850` (`0x4c715a → 0x407880 jmp 0x5d9850`), which builds the same
`BlobDataFileReference` (`0x7155f0` at `0x5d9934`). The third/fourth strings
cover `replacementPath`/`contentType`; the extension is a token `String` and,
as shown in §2.3, the extension layer cannot authorize anything on this build.

### 4.2 The sink (PROVEN)

When the blob is later loaded, the `BlobData` file items are consumed in the
network process by `0x6e6cb0` (it iterates 0x40-byte `BlobData::Item`s, checks
item type at `+0x18`, and calls `0x6c4d80` at `0x6e75f6`). `0x6c4d80` walks the
file references and opens the path String it derives from the blob **read-only**:

```
6c4f80  48 8d bd 70 fe ff ff   lea  rdi,[rbp-0x190]   ; path String
6c4f88  ba 01 00 00 00         mov  edx,1
6c4f8d  31 f6                  xor  esi,esi           ; FileOpenMode::Read
6c4f8f  31 c9                  xor  ecx,ecx
6c4f91  e8 ca 68 cd ff         call 0x39b860          ; FileSystem::openFile
6c4f96  89 85 8c fe ff ff      mov  [rbp-0x174],eax
6c4f9c  83 f8 ff               cmp  eax,-1
6c4f9f  0f 84 c7 00 00 00      je   0x6c506c          ; open failed
```

Immediately before the open, the only check is `0x2cfe00` (String→CString then a
platform `stat`/`access`-class call at `0x2ad8ec0`) — an existence gate, not an
allow-list. There is **no** path prefix, no `realpath`, no allow-list, no
extension consume.

**Effect:** `NKNetworkProcess` opens an arbitrary renderer-supplied path
read-only and streams its bytes back as the `blob:` resource. That is a
**read oracle across the peer boundary**, the same class as the prior report's
`0xb1` finding, now with the actual peer-side open site identified.

**Reachability:** INFERRED, not PROVEN in the direct-call graph. The blob
serving runs through `NetworkResourceLoader` (virtual dispatch); none of
`0x6e6cb0`, `0x6c4d80` or `0x6e75f6` is in the direct-call closure of
`ScheduleResourceLoad (0x4c411f)`, `PerformSynchronousLoad (0x4cc06c)` or the
class-0x20 loader messages. The web process holds the network connection and
the existing sender (`0x70b190`/`0x70b210`) can emit `0xb1`; whether the
registered blob is then served from this exact `BlobData` code is the one
missing static link.

### 4.3 Why it is not a write

The open is `mode 0`; `FileSystem::openFile` translates that to `flags = 0`
(`O_RDONLY`, `0x39b8a2..0x39b8d5`). The `replacementPath` in `0xb2` is not
opened by the `BlobDataFileReference` vtable methods (`0x1836470`, `0x18364f0`,
`0x1836580`, `0x1836a50`); their reachability closure contains **no** `open`,
`rename` or `ftruncate`. So there is no "write blob to replacement path"
primitive in this build.

---

## 5. Candidate 2 — OPFS `NetworkStorageManager` (class 0x22)

### 5.1 Mapping (new)

Dispatcher `0x4f6ba4` (class `0x22`, ids `0x195..0x1d0`, table `0x3020fd4`).
The file-system subset:

| id | message | handler |
|---|---|---|
| `0x1b7` | `FileSystemGetDirectory` | `0x4f6e8c` |
| `0x1bb` | `GetDirectoryHandle` | `0x4f7438` |
| `0x1bc` | `GetFile` | `0x4f6e34` |
| `0x1bd` | `GetFileHandle` | `0x4f7cd0` |
| `0x1be` | `GetHandle` | `0x4f7c79` |
| `0x1ab` | `CreateSyncAccessHandle` | `0x4f6fd6` |
| `0x1c3` | `Move` | `0x4f77c6` |
| `0x1ca` | `RemoveEntry` | `0x4f7d49` |
| `0x1cf` | `Resolve` | `0x4f702e` |
| `0x1c7` | `Persist` | `0x4f6f05` |

These are Origin-Private-File-System operations executed in the network
process; the handles are looked up in a hash map (`0x6e65e0`, entries 0x48
bytes, `[obj+0x50]`), paths are built by `FileSystem::pathByAppendingComponent`
(`0xdedd0`), and the file open/create is `0x6d9710` → `0x6ca780` →
`0x6ca7e1` with `esi=2` (`O_RDWR|O_CREAT`) → `FileSystem::openFile 0x39b860`.
`Move` reaches `FileSystem::move 0x106400` / `rename 0x2ad93b0` at `0x106461`;
`RemoveEntry` reaches the storage removal helpers.

### 5.2 Server-side name validation (PROVEN, closes traversal)

Every name-taking path (`GetFileHandle`, `GetDirectoryHandle`, `GetHandle`,
`Move`, `RemoveEntry`) first calls `0x6cabc0` from `0x6caa60`:

```
6cabf3  lea rsi,[rip+0x2862871]   ; "."
6cac02  call 0x1b0340             ; name == "." ?
6cac0e  lea rsi,[rip+0x289fd06]   ; ".."
6cac1a  call 0x1b0340             ; name == ".." ?
6cac43  ...
6cac70  66 41 83 7c 45 00 2f     cmp word [r13+rax*2], 0x2f   ; UTF-16 '/'
6cac77  74 aa                    je  fail
6cac83  ...                       ; and the 8-bit loop
6caca0  41 80 7c 35 00 2f        cmp byte [r13+rsi], 0x2f     ; Latin-1 '/'
6caca6  0f 84 77 ff ff ff        je  fail
```

Empty (`cmp dword [rax+4],0`), `"."`, `".."`, and `/` (both encodings) are
rejected before the path join. This is the network-process-side equivalent of
`FileSystemHandle::isValidName`, and it is present in the receiver — a
compromised renderer cannot skip the web-process check to get `../` into the
storage root via a name.

`GetFile` (`0x4f6e34`) and `CreateSyncAccessHandle` (`0x4f6fd6`) decode an
identifier/origin only — their direct closures contain no `String` decoder
(`0x708410`), so no new name is taken; `Resolve`/`GetHandleNames` likewise
operate on an existing handle. `FileSystemGetDirectory` takes the
`ClientOrigin` (no name) and builds the per-origin directory. The origin string
encoder was **not** audited to instruction level in this pass; treat
"origin-field traversal" as a HYPOTHESIS, not a finding.

**Effect:** attacker-controlled file *content* can be created/written inside
the network process's own storage root (and renamed/removed there), within the
origin's OPFS subtree. That is peer-local storage abuse, not a system-tree
write.

---

## 6. UIProcess peer actions — no filesystem sink

Reachability sweep over all `WebPageProxy` normal/sync cases, `WebProcessProxy`,
`WebInspectorUIProxy`, `WebPasteboardProxy`, `NotificationManagerMessageHandler`
and `SpeechRecognitionServer`:

* **Only `open` reached: `0x10093b9`, `/dev/urandom`.** No `0x39b860`, no
  `0x106400`, no `ftruncate`, no `stat` on a message string.
* `RunOpenPanel (0x597 → 0x508e53 → 0x50acf0)`: decodes `frameID`,
  a second object id, `FileChooserParameters` (`0x57d5b0`: two bools,
  accept-MIME `Vector<String>`, extensions, a `String` directory URL, more
  vectors) and calls `0x40bb60 → 0x789f40`, which allocates a
  `WebOpenPanelResultListenerProxy` and invokes the **UI-client** callback. No
  `open`, no gesture check. The file path is chosen by the user and travels
  UI→web in `WebPage_DidChooseFilesForOpenPanel`.
* `RevealFileExternally (0x4f2)`, `Save (0x4f3)`, `OpenURLExternally (0x4ee)`:
  decode a `String` and call the inspector-client vtable (`0x40a850 →
  0x819c20`). The path leaves the module. (The WebInspector UI itself is not
  part of this build's process set by default.)
* `DidFinishLoadingDataForCustomContentProvider (0x556)`: decodes MIME/data and
  calls `0x511cb0`; no path.
* `SaveRecentSearches (0x599 → 0x516b20)`: decodes a string and writes the
  UI-process recent-searches store at its fixed path; no renderer path.
* Pasteboard (`0x8b`/`0x18b`): string/data only, in-process clipboard; no file.
* Notifications (`0x23`): `ShowNotification`/`Cancel` etc. call the UI client
  (app decides whether to call `libSceNotification`); no service import here.
* Downloads (`DownloadProxy` class 0x5, `WebPageProxy_DecidePolicy*`): policy
  callbacks; no path open.

---

## 7. Best safe oracle (no console needed to design)

**Blob-path read across the jail.** From the WebContent ROP, on the
`NetworkConnectionToWebProcess` connection:

1. send `0xb1` (`RegisterInternalBlobURLOptionallyFileBacked`) with
   `url = blob:galb/x`, `srcURL = blob:galb/x`,
   `fileBackedPath = <a file the network process can read but WebContent
   cannot>`, `contentType = application/octet-stream`;
2. request `blob:galb/x` through a normal subresource load and compare the
   returned bytes with a direct `open()` attempt in WebContent.

**Path choice matters.** `/dev/urandom` is *safe* but proves only that the
network process's devfs is visible (WebContent can open it too, so it is not a
boundary test). The useful boundary path is one probe207 showed WebContent gets
`EACCES` on, e.g. `/user/system/webkit/...`, or a network-process-private store
path. **Controls:** a non-existent path must fail; the same path opened directly
from WebContent must fail. Do not point it at a blocking or ring device.

A second, purely defensive oracle for candidate 2: send
`0x22/0x1bd GetFileHandle` with `name = "../../system/x"`; the expected result
is an error from `0x6cabc0` (and no file created). That confirms the validator
without any privileged path.

**Is a boot worth it?** Not on the strength of this lane alone. The sink and
the missing allow-list are static facts; the only open question is whether the
registered blob is served through `0x6e6cb0`. If a console session is already
planned for the main line, spend 10 minutes adding the `0xb1` + `blob:` load
probe as an oracle; do not schedule a boot for it.

---

## 8. Ruled out (explicit, with evidence)

| area | verdict | evidence |
|---|---|---|
| direct system-service call with a renderer path/length | **absent** | 1237 imports → 16 named `.prx` libraries + `Nt*` groups, none of `SystemService/RegMgr/Ipmi/SysCore/ShellUI/Notification/AppContent/SaveData/MediaFramework`; no such string |
| UIProcess `open`/write of a message path | **absent** | reachability sweep from all 0x8a/0x18a/0x90/0x85/0x8b/0x23/0x73 handlers reaches only `open@0x10093b9` (`/dev/urandom`, RO string `0x2fcd5a4`) |
| UIProcess `rename`/`unlink`/`mkdir` on a message path | **absent** | only `rename` site in the module is `0x106461` inside `FileSystem::move`, reached only from storage/OPFS code, never from a 0x8a/0x90 handler |
| device `ioctl` from any peer | **absent** | no `ioctl` import, string, or syscall stub in `libkernel_web` import set (prior result re-confirmed by the syscall-stub join) |
| `file://` resource load opening a file in NKNetworkProcess | **not found** | `ScheduleResourceLoad`/`PerformSynchronousLoad` closures reach only `/dev/urandom`; no `FileSystem::openFile` |
| download destination as a renderer path | **closed** | `StartDownload 0x4c3fdb` / `ConvertMainResourceLoadToDownload 0x4c3e3b` carry a request, not a destination; destination comes from the UI client in `NetworkProcess_DownloadRequest` (UI→net) |
| OPFS name traversal (`../`, `/`) | **closed** | `0x6cabc0`: rejects `""`, `"."`, `".."`, `'/'` (16-bit `cmp word [r13+rax*2],0x2f` at `0x6cac70`; 8-bit at `0x6caca0`) |
| OPFS handle-id messages as path input | **closed** | `GetFile 0x4f6e34`, `CreateSyncAccessHandle 0x4f6fd6`, `Resolve 0x4f702e` decode a handle identifier; the name is fixed at handle creation |
| blob `replacementPath` write | **not found** | `BlobDataFileReference` vtable methods `0x1836470/0x18364f0/0x1836580/0x1836a50` reach no `open`/`rename`/`ftruncate` |
| GPU/media/mock-capture/XR peers | **dead** | no dispatcher for 0x9, 0x24/0x25, 0x36..0x43, 0x44, 0x4d, 0x5e; no GPU/media process in the 3-process layout |
| UI inspector path → `open` in this module | **no sink** | `0x532df4`/`0x5331dd`/`0x532f5f` decode a `String`, then call the client vtable `0x40a850 → 0x819c20` |
| system-service calls via `libSceSysmodule` | **not demonstrated** | no service library name/string and no NID resolved to a service client; sysmodule is used for the module's own dependency preload |

---

## 9. Single next step

**Static, no boot:** finish the one missing link in candidate 1 — prove that the
registered blob is served through `0x6e6cb0`/`0x6c4d80`. Concretely: find the
`NetworkResourceLoader` virtual method that loads a `blob:` URL
(`BlobRegistryImpl::getBlobDataFromURL` → `NetworkResourceLoader::didReceiveResponse`
/ `tryGetOrCreateBlobDataFileReference`) by locating the five callers of
`0x6e6cb0` (`0x6eb550`, `0x6f1238`, `0x6fbe36`, `0x6ff8e9`, `0x700b3a`), and
check whether the `BlobData::Item` file path at `+0x20` is the String the
renderer sent in `0xb1` (trace it back through `0x5d9c10`/`0x7155f0`). If yes,
the read primitive is PROVEN and can be banked without hardware; if the path is
copied to a temp file first, the primitive collapses to the network process's
own temp namespace.

**Boot:** not worth it for this lane. If a boot is already scheduled, add the
`0xb1` + `blob:` read of a WebContent-`EACCES` path as a cheap oracle and the
`0x22/0x1bd` `"../../"` name as a negative control. Nothing here reaches the
kernel surface the main line is chasing.
