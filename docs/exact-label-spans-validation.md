# Exact-build label spans: PE and ELF

Bead `r2corpus-88p.4`. Schema 1 still checks ELF identity and expected load
mappings, not where a script's labels point. Schema 2 adds a narrow gate for
literal `f code.NAME SIZE @ IMAGE_VA` and `f data.NAME SIZE @ IMAGE_VA` flags.
The gate hashes both inputs before inspecting coordinates, parses the actual
asset that was hashed, and reports file offsets without sourcing anything.
It does not prove label names, symbol sizes, function boundaries, or the
trustworthiness of a provenance manifest. See [the schema](../symbols/README.md).

- **ELF:** supports x86-64 LE executables and shared objects. The whole
  span must fit in one file-backed `PT_LOAD` interval using `p_filesz`;
  `p_memsz` alone would incorrectly accept zero-filled BSS. Code requires
  `PF_X`; data requires a non-executable interval. Section headers are not
  needed.
- **PE:** supports I386 and AMD64. Subtract the preferred `ImageBase` to
  interpret the RVA, and constrain the span to one section's virtual extent
  and actual file-backed raw bytes. PE headers and the raw padding beyond
  `VirtualSize` are not label spans. Code additionally cannot overlap the
  export directory, even if its section declares execute permission.
  A forwarder string is data, not code or a resolved runtime address.

## Offline release validation

Reused the [pinned Microsoft kernel32.dll pair](windows-runtime-profile-check.md)
(10.0.26100.1882) and [pinned host glibc](coverage-evidence.md#glibc-x64),
read-only in network-disabled Bubblewrap. LLVM 23.1.5 gave independent
section geometry, code export RVA and forwarder target string. The raw
oracle found that exact NUL-terminated string inside the PE export directory;
Radare2 6.2.7 agreed on both image VAs and file offsets. GNU readelf 2.47
provided ELF dynamic symbols and `PT_LOAD` extents.

| Release | Code `VirtualAlloc`: RVA → file offset | Forwarder `AcquireSRWLockExclusive`: RVA → file offset |
| --- | --- | --- |
| AMD64 | `0x333c0` → `0x333c0` | `0xa6e45` → `0xa6e45` |
| I386 | `0x165f0` → `0x75f0` | `0x9931c` → `0x8531c` |

The code flag checked one byte, **not** the function size. Both forwarder
flags checked all 33 bytes including the trailing NUL of
`NTDLL.RtlAcquireSRWLockExclusive`. On glibc, `getpid` at `0xed540` accepted
its 12-byte file-backed span. `environ` at `0x220de8` lies in the virtual-only
portion of a load segment and was rejected.

Ten live controls rejected swapped PE builds, RVA used as image VA,
forwarder-as-code, spans crossing file-backed section ends, ELF BSS and
an unmapped ELF VA. The baseline adds sectionless ELF and synthetic PE
controls for near builds, wrong hashes, script commands, duplicate flags,
file-offset substitution, crossing raw bounds, and executable export-directory
overlap. See [JSON evidence](evidence/exact-label-spans.json).

No existing assets were annotated or promoted. The seven legacy session
packs remain `manual-review`. Raw images, arbitrary scripts, other ELF
machines, PE rebasing, relocations and runtime binding are out of scope.

From the corpus root with the previously approved DLLs staged:

```sh
w=/tmp/r2corpus-win-ndk.n3yig8
bwrap --unshare-net --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$w/kernel32-x64.dll" /inputs/kernel32-x64.dll \
  --ro-bind "$w/kernel32-x86.dll" /inputs/kernel32-x86.dll \
  --ro-bind "$PWD/tool" /tools --chdir /tmp python3 /tools/check_live_label_spans.py
```
