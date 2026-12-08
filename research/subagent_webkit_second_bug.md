# Second WebKit/WebContent bug — 14.00 static audit

**Target:** `dump/libSceNKWebKit.sprx` (retail 14.00, WebKit-7616.1.27.211.1),
plus the 14.00 kernel (`dump/kernel_1400/kernel_1400.elf`) and the WebKit wire
table. Read-only static work; no hardware, no console, no commit, no upload.

**VA -> file:** LOAD 0 (`VA 0..0x2adc66e`, E) has `p_offset 0x4000`, so
`file = VA + 0x4000`. The RO LOAD (`VA 0x2ae0000`) and both RW LOADs
(`VA 0x3134000`, `0x3358000`) also use `+0x4000`. The final string/reloc LOAD
(`VA 0x33939f0..0x3987bb0`) uses `file = VA - 0x24000`; the dynsym/strtab/
`.rela.dyn`/wire table live there. Confirmed against `readelf -lW` and by
reading the wire records.

---

## 0. Verdict (short)

**No new candidate reaches a kernel copyin/copyout or a gated ioctl.** The
second-bug hunt closes shape A structurally and shape B for the only peers that
exist on this build:

1. **Shape A is absent by construction.** `libSceNKWebKit.sprx` contains
   **zero `syscall` instructions**. A full Capstone 5 linear sweep of the whole
   executable LOAD (11,845,058 instructions) finds none. All kernel entry is
   through `libkernel_web` imports: 106 exports, of which 20 are raw
   `mov rax,num; syscall` stubs and a further ~13 are ordinary POSIX wrappers
   (`open`, `read`, `write`, `sendto/sendmsg/recvfrom/recvmsg`, `select`,
   `umtx_op`, `sigaction`, `ftruncate`, `msync`, `shm_open`, `close`). The
   decisive negative is that **`ioctl` is not reachable at all** — there is no
   `ioctl` import, no wrapper whose body calls stub 54, and no `ioctl` string in
   the module. The three `open` sites are `/dev/urandom` (two sites) and
   `FileSystem`'s own jail path, not page strings. A page JS -> WebKit -> kernel
   confused deputy through a device ioctl does not exist on 14.00.
2. **The three prior "uncertain" UIProcess leads are now closed at
   instruction level:** `shm_open` is called with the anonymous name
   `(char*)1`, not a page string; every IPC file descriptor is popped from the
   message's SCM_RIGHTS array, not read as a raw process fd; and the
   `ShareableBitmap` product check is `bytesPerRow * height`, not
   `width * height`. The last one closes the "3x OOB in UIProcess" hypothesis.
3. **Shape B cannot reach the gated devices.** The PS5 build is a three-process
   WebKit: probe203's listing of `<app>/common_ex/lib` contains
   `NKWebProcess.self`, `NKUIProcess.self`, `NKNetworkProcess.self` and no
   GPU/media image. Correspondingly, the GPU/media receiver classes (`0x9`,
   `0x24/0x25`, `0x36..0x43`, `0x44`, `0x4d`, `0x5e`) have **no dispatcher** in
   the module (the strong, code-level evidence; the directory listing is
   corroboration, not proof of what is spawned). The only peer that is both
   present and not covered by the closed UIProcess lane is `NKNetworkProcess`,
   and its one new renderer-controlled action is the **file-backed blob
   registry**, which is a *read-only file* primitive bounded by the
   network-process jail — not a kernel R/W primitive.
4. **Best new lead (rank 1):** `NetworkConnectionToWebProcess_RegisterInternalFileBlobURL`
   (wire `0xb2`) and `..._RegisterInternalBlobURLOptionallyFileBacked`
   (`0xb1`). The renderer supplies a filesystem path that `NKNetworkProcess`
   later opens. `0xb1` has **no sandbox-extension parameter at all** upstream;
   `0xb2` takes one, but the PS5 `SandboxExtension` layer is a non-Cocoa stub.
   Primitive: arbitrary **read** in the network process, if that process's jail
   is wider than WebContent's. Oracle and gate are in §7. This is a
   privileged-peer file primitive, **not** kernel R/W.

**Next surface:** `NKNetworkProcess` — the only WebKit peer whose code is
present and not yet audited. In particular its response parser stack
(`libcurl.prx`, `libSceLibreSsl3.prx`) fed by attacker-controlled HTTP, and the
`NetworkConnectionToWebProcess` file/blob handling above. There is no local
artifact for the GPU/media receivers, and the gated-device authids are service
authids that no WebKit process carries.

---

## 1. Method

| Artifact | Use |
|---|---|
| `dump/libSceNKWebKit.sprx` | full disassembly, dynsym/JMPREL, wire table, dispatch sites |
| `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` | `syscall number -> stub RVA` (326 stubs) |
| `dump/libkernel_web.sprx` | NID `->` export value; join to the stub table names the imports |
| `dump/sysent_1400.csv` | number `->` name/arity |
| `dump/kernel_1400/kernel_1400.elf` | `shm_open` anonymous branch, authid notes |
| `research/subagent_device_gates.md`, `subagent_jail_consumers.md`, `pivot_findings.md` | gated authid sets, three-process model |
| `research/subagent_uiprocess_handlers.md`, `subagent_diddestroyframe.md` | prior UIProcess closures (not re-done) |

The import naming is exact: for every WebKit `R_X86_64_JUMP_SLOT`, the NID is
read from `.dynsym`, matched against `libkernel_web`'s export table, and the
export `st_value` is looked up in `LIBKERNEL_WEB_STUBS`. 1,237 imports resolve;
106 are `libkernel_web` exports; 20 are syscall stubs.

---

## 2. Task 1 — platform-layer syscall surface

### 2.1 No direct syscalls

```
text = LOAD 0, VA 0..0x2adc66e, file 0x4000..
Capstone 5, skipdata, 64-bit: 11,845,058 instructions, 0 `syscall`
```

The 174 raw `0f 05` byte pairs are inside branch displacements (`0f 84/85/87
... 0f 05`) and other immediates; none is an instruction start. `sysenter`
(27) and `int 80` (171) patterns are likewise non-instruction data.

Consequence: the only kernel surface is the `libkernel_web` import set. WebKit
also calls `libScePosixForWebKit.prx` / `libSceLibcInternal.prx`, but those
execute in the *same* WebContent process and therefore do not cross a
privilege boundary; they matter only as possible argument carriers, and they
carry no `ioctl` (no `ioctl` string exists in the module).

### 2.2 The imported kernel surface and its call sites

The NID join gives **106 `libkernel_web` exports**. 20 are raw syscall stubs
(one PLT stub each, 89 direct `call` sites). The other 86 are ordinary libkernel
helpers; following each export's `st_size` and its direct `call`/`jmp` to a
stub identifies the syscalls it can reach. The union is small and ordinary:

| wrapper (libkernel_web export) | size | syscall | direct call sites in WebKit |
|---|---:|---|---:|
| `0x27a30` | 0x132 | 5 `open` | 3 (`0x39b8de`, `0x10093b9`, `0x2ab0fe9`) |
| `0x27d80` / `0x1c14d0` | 0x54 | 3 `read` | 3 |
| `0x282c0` / `0x2e2320` | 0x53 | 4 `write` | 1 helper |
| `0x2220` | 0xb | 133 `sendto` | 1 |
| `0x27f90` | 0x51 | 28 `sendmsg` | 1 |
| `0x8310` | 0xb | 29 `recvfrom` | 1 |
| `0x27ec0` | 0x52 | 27 `recvmsg` | 1 |
| `0x27f20` | 0x6a | 93 `select` | 2 |
| `0x2a380` | 0x5e | 454 `umtx_op` | 2 |
| `0x1390` | 0x20a | 416 `sigaction` (+340) | 6 |
| `0x17dc0` | 0x5 | 480 `ftruncate` | 5 |
| `0x27990` | 0x8 | 65 `msync` | 1 |
| `0x1d9d0` | 0x18 | 482 `shm_open` | 1 |
| `0x27650` | 0x6a | 6 `close` | many (normal cleanup) |

and the 20 raw stubs: `exit(1), getpid, getsockname, dup, munmap(13),`
`mprotect(2), madvise(8), socket(2), bind, setsockopt(10), listen, getrusage,`
`getsockopt, rename(1), socketpair(3), stat(6), fstat(5), clock_gettime(4),`
`sched_yield(10), shm_open(1)`.

**No `ioctl` (54) entry exists** in this union: the `ioctl` raw stub is not
imported, and no wrapper body of any of the 106 imports calls it within its
`st_size`. A second check disassembled every imported `libkernel_web` body and
looked for an inline `syscall`: only the 20 raw stubs contain one, so no wrapper
hides a direct ioctl either. The earlier "no device ioctl" conclusion therefore
holds, now with the correct import count. `mmap` is imported from a different
library (`Nt7Cij4dVU4#N#O`, not `libkernel_web`) and is used only on the private
`shm_open` fd (§3.1). `kqueue`, `aio_*`, `sigreturn`, `jitshm_*`, `regmgr`,
`dmem`, `a53*` are absent.

### 2.3 Paths and lengths

The three `open` sites are the only path consumers:

* `0x39b8d8`: `FileSystem::open` from a `WTF::String` converted at `0x74990`;
  the path is WebKit's storage/cache path under the jail root (page can
  influence an origin/filename component, not the root or the syscall args).
* `0x10093b9`: `open("/dev/urandom", O_RDONLY)`; the `lea` at `0x100939a`
  resolves to the RO string `/dev/urandom` (`VA 0x2fcd5a4`), and the loop
  retries only `EINTR`.
* `0x2ab0fe9`: the same `open("/dev/urandom", O_RDONLY)` — the `lea` at
  `0x2ab0fd9` (`r14`) also resolves to `0x2fcd5a4`. The earlier BSS `lea`
  (`0x2ab0faa -> 0x3393148`) is the argument to the `0x2ad7b30` probe, not to
  the open.

So the module's only device open is the fixed `/dev/urandom`; the only other
`open` is `FileSystem`'s jail path. There is no page-supplied path.

`read`/`write` are the generic `readAll`/`writeAll(fd, buf, len)` helpers
(`0x1c14d0`, `0x2e2320`); their `len` is the caller's buffer size, and the
kernel clamps to the user range. `stat`/`fstat` are VFS metadata; `rename` is
`FileSystem` (`0x106400`) with two WebKit strings. None of these reaches a
kernel `copyin`/`copyout` with an attacker-chosen size or a device `cmd`.

---

## 3. Task 2 — the four kernel-consumer hypotheses, resolved

### 3.1 `shm_open`: anonymous, not page-named — **CLOSED**

`SharedMemory::allocate` (`0x43c370`) creates its object with the Sony
"anonymous shm" convention:

```
43c3a0  bf 01 00 00 00   mov edi, 1        ; name = (char*)1
43c3a5  be 02 02 00 00   mov esi, 0x202    ; O_RDWR|O_CREAT
43c3aa  ba 80 01 00 00   mov edx, 0x180    ; 0600
43c3af  e8 4c b6 69 02   call 0x2ad7a00    ; PLT 482 = shm_open
43c3b4  83 f8 ff         cmp eax, -1
43c3d0  44 89 ff         mov edi, r15d      ; fd
43c3d3  4c 89 f6         mov rsi, r14       ; size
43c3d6  e8 05 b6 69 02   call 0x2ad79e0    ; ftruncate(fd,size)
43c461  e8 0a ff 69 02   call 0x2adc370    ; mmap(NULL,size,RW,SHARED,fd,0)
```

The kernel's `shm_open` (`0xffffffff80a1c0d0`) takes the special branch when
`uap->name == 1`:

```
80a1c127  mov r12, [rsi]        ; uap->name
80a1c16b  cmp r12, 1
80a1c16f  je  0x80a1c1ce        ; anonymous: skip prefix/strlcpy/copyinstr
```

So the name is never copied from the caller and never participates in the jail
prefix. There is no page-controlled shm name and no name-collision with a
privileged object. (The prior note's `0x80a1c1ac` prefix analysis applies only
to non-anonymous callers.)

### 3.2 IPC file descriptors are SCM_RIGHTS indices — **CLOSED**

The `SharedMemory::Handle` decoder `0x5c8770` first calls `0x710d20`, which is
`IPC::Decoder::decodeFileDescriptor`:

```
710d2e  8b 46 2c           mov eax, [rsi+0x2c]      ; fd count in this message
710d37  48 85 c0           test rax, rax
710d3a  74 56              je  fail
710d3c  49 8b 4e 20        mov rcx, [r14+0x20]      ; SCM_RIGHTS fd array
710d40  44 8b 64 81 fc     mov r12d, [rcx+rax*4-4]  ; pop last fd
710d45  c7 44 81 fc ff ff ff ff   mov dword [rcx+rax*4-4], -1
710d89  45 89 6e 2c        mov [r14+0x2c], r13d     ; count--
710d8d  44 89 23           mov [rbx], r12d          ; returned fd
```

A sender cannot name an arbitrary receiver fd: the value must index fds that
were actually attached to this message with SCM_RIGHTS. This **corrects** the
`subagent_uiprocess_handlers.md` §3.1/§3.2 caveat ("no visible check that the
fd was transferred"); the check is in the decoder, before the bitmap handler.
The `close(fd)` at `0x583b80` therefore only closes an fd the attacker sent.

### 3.3 `ShareableBitmap` size check is `bytesPerRow * height` — **CLOSED**

`0x583830` decodes a `ShareableBitmapHandle`: first the `SharedMemory::Handle`,
then the configuration. The configuration constructor is `0x717790`
(`ShareableBitmapConfiguration(IntSize, optional<ColorSpace>, bool,
unsigned bytesPerPixel, unsigned bytesPerRow)`):

```
717790  48 8b 06        mov rax, [rsi]      ; IntSize {w,h}
717793  48 89 07        mov [rdi], rax
717796  66 89 57 08     mov [rdi+8], dx     ; colorSpace + flag
71779a  88 4f 0a        mov [rdi+0xa], cl   ; isOpaque
7177a1  44 89 47 10     mov [rdi+0x10], r8d ; bytesPerPixel (wire)
7177a9  44 89 4f 18     mov [rdi+0x18], r9d ; bytesPerRow   (wire)
```

and the guard is:

```
583a6e  e8 1d 3d 19 00     call 0x717790
583a97  8b 45 80           mov eax, [rbp-0x80]   ; config+0x18 = bytesPerRow
583ac5  48 63 4d 9c        movsxd rcx, [rbp-0x64] ; config+4    = height
583ac9  48 0f af c1        imul rax, rcx         ; bytesPerRow * height
583ad0  48 c1 e9 20        shr rcx, 0x20         ; CheckedUint32 overflow
583ad4  0f 85 8a 00 00 00  jne fail
583ada  48 39 45 c0        cmp [rbp-0x40], rax   ; shm handle.size >= product
583ade  0f 82 80 00 00 00  jb  fail
```

`[rbp-0x40]` is the decoded `SharedMemory::Handle::m_size` (handle at
`rbp-0x48`, `+8`), matching upstream
`ShareableBitmap::create(configuration, sharedMemory)`'s
`sharedMemory->size() < configuration.sizeInBytes()`. The missing `*4` does not
exist; a small `bytesPerRow` also limits how far the UIProcess will ever walk.
The prior "3x OOB / SIGBUS" hypothesis is closed. The second check at
`0x717940` (a product of two configuration fields against a size) appears to be
the same predicate inside the `SharedMemory`/bitmap mapping, not a second,
weaker check.

### 3.4 `mprotect` is read-only — **CLOSED for W^X**

Both call sites pass `prot = 1` (`PROT_READ`), never `4` (`PROT_EXEC`):

```
c1797  4c 8b 37           mov r14, [rdi]        ; addr
c179a  ba 01 00 00 00     mov edx, 1            ; PROT_READ
c179f  48 89 f3           mov rbx, rsi          ; len
c17a2  4c 89 f7           mov rdi, r14
c17a5  e8 86 76 a1 02     call 0x2ad8e30        ; mprotect(addr,len,READ)

245bc89 4c 89 f6          mov rsi, r14
245bc8c ba 01 00 00 00     mov edx, 1
245bc91 4c 89 ff          mov rdi, r15
245bc94 e8 97 d1 67 00     call 0x2ad8e30        ; mprotect(addr,len,READ)
```

This is `JSC`/allocator read-only protection. Even if a page could steer the
range, it cannot make WebKit mint an executable mapping; the existing chain's
`mprotect(PROT_EXEC)` denial is not bypassed here.

---

## 4. Task 3 — renderer -> peer IPC surface

### 4.1 Wire table and installed receivers

Wire table base `0x325f5b0`, 16-byte records (`+0 u64 name`, `+8 u16 class`,
`+10 u8 flags`), names resolved through `.rela.dyn` at `0x3457080`. The table
runs to ID `0x9c2` (2,498). Dispatchers are the generated
`movzx eax, word [rdx+0x32]; add/sub eax, base; ... jmp [table+eax*4]` pattern;
a byte scan plus Capstone found every such site in the module.

Present (examples): `0x95 NetworkConnectionToWebProcess` (`0x4c3974`),
`0xcf NetworkProcessConnection` (`0x5515e9`), `0xd6 NetworkProcessProxy`
(`0x534766`), `0x4a5 WebCookieManager` (`0x4bfea3`), `0x8a WebPageProxy`
(`0x508805`, sync `0x5187d9`), `0x90 WebProcessProxy` (`0x52d542`), `0x8f
WebProcessPool` (`0x52cb69`), `0x8e WebProcess` (`0x53fd82`), `0x89 WebPage`
(`0x5587fa`), `0x18`-family and storage/broadcast classes.

**Absent:** no dispatcher exists for `0x9 GPUConnectionToWebProcess`,
`0x24/0x25 PlatformXR`, `0x36..0x43 Remote*` (CDM/GPU/Media), `0x44
RemoteGraphicsContextGL` (base `0x29a`), `0x4d RemoteMediaPlayerProxy` (base
`0x36d`), `0x5e RemoteRenderingBackend`, `0x15 MediaPlayerPrivateRemote`.
These classes are generated in the wire table (the `.messages.in` header is
compiled into the common core) but their receivers are not linked into this
module.

This agrees with probe203's three process images
(`NKWebProcess.self`, `NKUIProcess.self`, `NKNetworkProcess.self`), with no
GPU/media image in that listing. So the whole `RemoteGraphicsContextGL` /
`RemoteMediaPlayerProxy` / `RemoteAudioDestinationManager` family is dead here,
and the gated-device authids (GC/GPU `0x4800000000000003`, video
`0x480000000000100f/1016`, RCMgr `0x4800000000010003`) are not reachable by
compromising any WebKit peer. They remain reachable only by a kernel write that
patches a credential — i.e. by the primitive that is still missing.

### 4.2 The one new, present peer channel: file-backed blobs

`NetworkConnectionToWebProcess` dispatcher `0x4c3974`, class `0x18`, first ID
`0x95`, table `0x3020a8c`. The two file-path handlers:

| wire | name | handler |
|---|---|---|
| `0xb1` | `RegisterInternalBlobURLOptionallyFileBacked` | `0x4c40ff -> 0x4c7c60` |
| `0xb2` | `RegisterInternalFileBlobURL` | `0x4c410f -> 0x4c6f80` |

`0x4c7c60` decodes **two URLs + two strings** (`0x584910`, `0x708410`) and
forwards them; upstream this is
`registerInternalBlobURLOptionallyFileBacked(url, srcURL, fileBackedPath,
contentType)`. Its file reference is created as
`BlobDataFileReferenceWithSandboxExtension::create(fileBackedPath)` — **no
sandbox extension argument at all** (the message has none).

`0x4c6f80` decodes one URL + three strings and forwards them at `0x4c715a`
(`call 0x407880`); upstream this is `registerInternalFileBlobURL(url, path,
replacementPath, SandboxExtension::Handle&&, contentType)`. The 14.00 handler
has the path fields; the sandbox-extension handle is the only gate and, on
non-Cocoa, `SandboxExtension` is a stub (`maybeInitializeSandboxExtensionHandle`
is compiled in — string at `0x2f1774f` — but the token does not carry a path
check on this platform).

Because the handle is a *capability* the renderer can only replay, not mint,
`0xb2` is weak for an attacker. `0xb1` is the interesting one: the path is
plain data and the network process must rely on its own jail to reject it.

### 4.3 UIProcess (prior lane) — not re-done

The five audited handlers (`0x6a3`, `0x9a0`, `0x6b2`, `0x6a8`, `0x58d`) are
closed as DoS/no-op. Two facts from this pass bound the rest:

* `0x9bd WebProcessProxy_GetNetworkProcessConnection` (`0x52f728`) is a normal
  sync reply building a `NetworkProcessConnectionInfo` (socketpair fd +
  extension); it does not let the renderer choose the fd.
* No `WebPageProxy`/`WebProcessProxy` handler calls `ioctl`; the only UIProcess
  file paths are the `RunOpenPanel` result (user-driven), the `FileSystem`
  storage paths, and the fixed `/dev/urandom` open — none is a page-supplied
  path.

Re-auditing the remaining `0x527..0x5bb` decoders is possible, but it is the
"UIProcess lane" the brief declares closed, and the module has no device ioctl
and no page-path `open` for a handler to misuse.

---

## 5. Ranked candidates

| R | candidate | VA | JS reach | kernel consumer | missing check | primitive | conf. |
|---|---|---|---|---|---|---|---|
| 1 | `NetworkConnectionToWebProcess_RegisterInternalBlobURLOptionallyFileBacked` | `0x4c7c60` | high (`blob:`/file API path; native IPC already works) | `NKNetworkProcess` VFS (`open` on the supplied path) | no sandbox extension and no path allow-list; only the network-process jail | arbitrary **file read** in a peer with network caps; not kernel R/W | med (path) / low (privilege delta) |
| 2 | `NetworkConnectionToWebProcess_RegisterInternalFileBlobURL` | `0x4c6f80` | high | `NKNetworkProcess` VFS | relies on a `SandboxExtension::Handle`; on PS5 the layer is a stub | same as #1, weaker (needs a replayable token) | med |
| 3 | `WebProcessProxy_CreateSpeechRecognitionServer` | `0x52d564` | medium (`SpeechRecognition` feature) | UIProcess activates mic/audio path | no visible memory check; server parameters page-influenced | gated-device **use** by a more privileged peer; no memory corruption shown | low |
| 4 | `RemoteGraphicsContextGL_*` / `RemoteMediaPlayerProxy_*` | — | — | none on this build | receiver not linked (no disp.) | **dead** (no GPU/media process) | high |
| 5 | `ShareableBitmap::Handle` / `WebPageProxy_DidGetImageForFindMatch` | `0x583830` | high | UIProcess mmap | none — `bpr*h` vs shm size is correct; fds are SCM_RIGHTS | **closed** | high |
| 6 | `SharedMemory::allocate` / `shm_open` | `0x43c370` | high | kernel shm | name is `(char*)1` (anonymous) | **closed** | high |
| 7 | `mprotect` sites | `0xc17a5`, `0x245bc94` | low | VM map | `PROT_READ` only | **closed** | high |
| 8 | direct syscall confused deputy | — | — | — | 0 syscall insns; no `ioctl`; `open` only on fixed/internal paths | **absent** | high |

---

## 6. Instruction evidence for the top three

**1. `0x4c7c60` (`0xb1`) — renderer path into the network process.**
`0x4c7c60` decodes `URL, URL, String, String` into `[rbp-0xb0]`, `[rbp-0x80]`,
`[rbp-0x50]`, `[rbp-0x40]` (`0x4c7c93`, `0x4c7cac` calls to `0x584910`;
`0x4c7cc2`, `0x4c7cd8` calls to `0x708410`). All four are then moved into a
construction block and handed to the blob-registry call. There is **no**
comparison of the path against a root/allow-list anywhere between the decode
and the call. The only thing that can stop it is the `NKNetworkProcess` jail or
the (absent) extension. Upstream signature and the no-extension `create()` are
quoted in §4.2.

**2. `0x4c6f80` (`0xb2`) — same, with a token.**
`0x4c6f80` decodes `URL + String + String + String`
(`0x4c6fb3`/`0x708410` at `0x4c6fc9`, `0x4c6fdf`, `0x4c6ff5`) and forwards at
`0x4c715a` (`call 0x407880`). Upstream `registerInternalFileBlobURL` wraps the
path in `BlobDataFileReferenceWithSandboxExtension::create(path,
replacementPath, SandboxExtension::create(handle))`. The renderer can only
replay a token it was given; the question is whether PS5's non-Cocoa
`SandboxExtension` enforces anything. `0x4c7c60` is strictly stronger because
its message carries no token to begin with.

**3. `0x583830` — the closed UIProcess memory-safety lead.**
`0x583a6e call 0x717790` builds the configuration with `r8d = bytesPerPixel`
and `r9d = bytesPerRow`; `0x583a97..0x583ada` computes `bytesPerRow * height`,
rejects a 32-bit overflow, and requires `shm_handle.size >= product`. There is
no path in this function that multiplies `width` by `height` or by 4. Combined
with the SCM_RIGHTS pop at `0x710d40`, the "attacker bitmap handle" family is
closed: the attacker can only map its own memfd with a self-consistent size.

---

## 7. Best bug + oracle (no hardware run)

**Bug:** a renderer can register a blob URL whose backing file is an arbitrary
path (`0xb1`), and `NKNetworkProcess` will serve that file's bytes to the
renderer. The renderer never proves it was granted the file; `0xb1` has no
sandbox-extension field, and the non-Cocoa `SandboxExtension` layer does not
carry a path check. The only remaining guard is the `NKNetworkProcess` jail.

**Why it matters:** `NKNetworkProcess` is the only WebKit peer that (a) exists
on 14.00, (b) is reachable from the renderer with attacker data, and (c) has
not been audited. If its jail is wider than WebContent's (cache/data/temp,
`/dev/urandom`-class nodes, or the system library tree), this is a read
primitive across a privilege boundary. It is **not** a kernel primitive: the
network process's authid is an app authid, not a GC/video/RCMgr service authid,
so it does not unlock the gated devices.

**Oracle (safe, no gated device):** from the WebContent ROP, send wire `0xb1`
on the `NetworkConnectionToWebProcess` connection with `url = blob:galb/x`,
`srcURL = blob:galb/x`, `fileBackedPath = <a file outside WebContent's jail but
inside the app's>`; then issue a normal resource load for `blob:galb/x` and
compare the returned bytes. Control: the same message with a path that does not
exist must fail. If the bytes come back, the network process opened the path
and the extension/jail did not stop it; if it errors, the jail is the gate and
the lane is closed to read-only, jail-local data. A second run with
`fileBackedPath = /dev/urandom` distinguishes "devfs visible to the network
process" from "file tree only"; do not point it at a ring/blocking device.

**Verdict on the bug:** real WebKit code path; primitive is read-only and
bounded; confidence medium that it crosses a boundary, high that it is the only
new peer channel.

---

## 8. Closure summary and next surface

| family | exact gate that closes it |
|---|---|
| direct syscall confused deputy | **no `syscall` instruction**; 106 `libkernel_web` imports; **no `ioctl`** reachable; the only `open` paths are `/dev/urandom` (2 sites) and `FileSystem`'s own path |
| device ioctl with JS args | **no `ioctl` string/import** anywhere in the module; the only `/dev/` path is the fixed `/dev/urandom` |
| shm name confusion | `shm_open` is called with `name = (char*)1`; kernel `0x80a1c16b` skips prefix/copyinstr |
| fd confusion in a peer | `0x710d20` pops fds only from the message's SCM_RIGHTS array |
| bitmap size OOB in UIProcess | `0x583ac5..0x583ade` checks `bytesPerRow * height` against the real shm size |
| W^X via WebKit | both `mprotect` sites pass `prot = 1` (`PROT_READ`) |
| GPU/media peer | no receiver linked in the module; probe203's process list has no GPU/media image |
| gated devices (regmgr/jitshm/dmem/a53/hid/sound) | require service authids (`0x4800000010000004/11/12/13/1010`, `0x4800000000001002/3/7/...`, GC `...0003`, video `...100f/1016`, RCMgr `...1003`); no WebKit peer carries them |

**Single next surface:** `NKNetworkProcess`. Two concrete tasks, both static:
1. finish the `NetworkConnectionToWebProcess` audit for the remaining path/fd
   consumers (`StartDownload` suggested name, `ConvertMainResourceLoadToDownload`,
   `RegisterInternal*BlobURL*`, `WriteBlobsToTemporaryFilesForIndexedDB`);
2. audit the network response parser stack (`libcurl.prx`,
   `libSceLibreSsl3.prx`, certificate handling) with a page-hosted server
   response as the input. This is the only peer whose code is present and whose
   authid/jail is strictly wider than WebContent's; it is still an app-context
   peer, so it buys a sandbox escape, not the gated kernel surface.

If the objective is strictly the gated kernel surface, the conclusion is
strategic: **no WebKit bug can reach it on 14.00** through a peer, because the
three-process WebKit has no service-authid process. The remaining route is the
kernel write primitive (EVFILT -15 / page-cache) that the main line is already
pursuing, or a credential patch from an unsandboxed `NKUIProcess` if a UIProcess
memory bug is ever found.
