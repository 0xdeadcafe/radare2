# Windows PE memory ABI and export forwarders

Bead `r2corpus-3ah.4`. Reviewed the declarations against Microsoft's
[`memoryapi.h` at `0a23c13a`](https://github.com/microsoft/win32metadata/blob/0a23c13af1db90043d98f5824f42802332ff113e/generation/WinSDK/RecompiledIdlHeaders/um/memoryapi.h).
`SIZE_T` is pointer-width; Windows `long` and `DWORD` remain 32 bits on x64.
The nine VirtualAlloc/Free/Protect/Query and process-memory declarations now
use `size_t` for the SDK's `SIZE_T`, pointers for handles, `unsigned long` for
`DWORD`, and a typed buffer for `VirtualQuery`. Removed stale overrides in
the shared and secondary Windows type headers. Radare2 `tfj` after the full
x64 profile confirmed the parameter widths. This covers declaration types,
not Radare2's default calling-convention display or every Windows ABI.

The [PE x64 baseline](mips-pe-profile-check.md) checks a synthetic local
code export and a `KERNELBASE.VirtualAlloc` forwarder. LLVM identifies the
forwarder explicitly. On Radare2 6.2.7 `iEj` shows it as `FUNC`; its raw
address is a string in non-executable `.edata`, not function code. Do not
rank or annotate the forwarder string as a function. Check the export
RVA against the export directory range and read the target string; distinguish
it from the file offset of a backed executable RVA. No runtime was run.

## Live Windows 11 vendor DLLs

Tested Microsoft `kernel32.dll` build `10.0.26100.1882` (AMD64 plus the
same-build x86 machine control). Both DLLs came directly from Microsoft's
symbol server and matched the SHA-256 pins from
[Winbindex metadata](https://winbindex.m417z.com/?file=kernel32.dll), which is
not a Microsoft-signed checksum. Only the embedded CodeView identity was
checked, not the contents or trust of a downloaded PDB.

| Machine | Microsoft URL | SHA-256 pin |
| --- | --- | --- |
| AMD64 | [`9512B36Ec7000`](https://msdl.microsoft.com/download/symbols/kernel32.dll/9512B36Ec7000/kernel32.dll) | `0ef1d5fbf26da8daa38abc232340bb8c63f370896e8b910f4eb2e6b1c9e07d4a` |
| x86 | [`D7553672f0000`](https://msdl.microsoft.com/download/symbols/kernel32.dll/D7553672f0000/kernel32.dll) | `02947a75d9a1bc642bff61e48e6cc3dd081bf687ee7971036e0eecdb3fe7202b` |

| Machine | LLVM/Radare2 CodeView identity | Scoped imports / exports |
| --- | --- | --- |
| AMD64 | `kernel32.pdb`, `CC04DD08-0E6D-9441-9DDD-D2F6FC4B7288`, age 1 | 13 IAT slots, 6 executable exports, 2 forwarders |
| x86 | `wkernel32.pdb`, `054E30AE-0A59-A935-8604-65DC91EDA39C`, age 1 | 4 IAT slots, 6 executable exports, 2 forwarders |

The first two LLVM import descriptors per DLL supplied the names and
IAT/import lookup table RVAs. This test used the PE section raw extents to
map each full 8-byte or 4-byte slot independently, then checked the raw
hint/name record, Radare2 `iij.plt` (slot image VA), and `irj.paddr` (slot
file offset). Do not equate a slot with a runtime-resolved address. On the
x86 control `RtlUnwind` is at IAT RVA `0x8199c`, file offset `0x6d99c`;
assuming RVA equals file offset would fail. The control is I386, not AMD64,
and received only the x86 profile after preflight.

For example, AMD64 `VirtualAlloc` is executable code at RVA/file offset
`0x333c0`. On x86 it is code at RVA `0x165f0`, file offset `0x75f0`.
`AcquireSRWLockExclusive` and `AddVectoredExceptionHandler` are forwarders
in both DLLs. Their export RVAs land inside the export directory, and
raw reads yield LLVM's NTDLL forwarder strings even though Radare2 calls
them `FUNC`. The nine memory API declarations also render with the SDK
parameter widths under both profiles. [Scoped JSON evidence](evidence/windows-kernel32-26100.1882.json).
No DLL or forwarder target ran. This is not proof of CRT signature-pack
precision, binary authenticity, or runtime binding. See the [unwind range
follow-up](windows-unwind-ranges-check.md) for why `.pdata` spans do not
necessarily match Radare2's inferred function size.

Reproduce from the corpus root with the pinned inputs:

```sh
w=/tmp/r2corpus-win-ndk.n3yig8
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w" /inputs --ro-bind "$PWD" /home/corpus/.local/share/radare2 \
  --setenv HOME /home/corpus --setenv XDG_DATA_HOME /home/corpus/.local/share \
  --chdir /tmp python3 /home/corpus/.local/share/radare2/tool/check_windows_runtime_profile.py
```
