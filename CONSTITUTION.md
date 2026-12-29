# Constitution

## Purpose

Generate **content** that enriches radare2's dataset where it's missing, improving reverse engineering quality and efficacy.

**We produce data, not software.**

## Single Source of Truth

This corpus repository is the **one canonical location** for reusable r2 knowledge.
A standalone checkout lives at `~/.local/share/radare2/`. AETHER may deploy the
corpus from its own `skel/.local/share/radare2/`; its installer and routing
configuration are part of that integration, not this repository.

| What lives here | What does NOT live here |
|---|---|
| types, profiles, magic, format, symbols | Vault findings, PoCs, target recon |
| radare2rc defaults | Per-target analysis artefacts |
| tool/ generators | Binary blobs, core dumps |
| zigns/ (corpus + session zsigs, committed to git) | Duplicate copies anywhere |

**Vault** (`vault/`) holds target-specific knowledge (Findings, Targets, Patterns, PoCs).
It never holds copies of r2 configuration — those live here only.

**Write-back:** verified function names, types, and print formats belong in
this corpus. Integration-specific helpers and mount behavior are not assumed
in a standalone checkout.

**Zignatures:** stored under `zigns/` and loaded by Radare2 via `dir.zigns`.
Missing optional packs reduce coverage; they do not prevent standalone use.

## Principles

### 1. Content Over Code
- Output: magic signatures, zignatures, format definitions, type definitions
- Code exists only to generate content
- If r2 already has it, don't add it

### 2. Simplicity
- Every file must justify its existence
- Scripts should be obvious and minimal
- When in doubt, leave it out

### 3. Reusable RE Corpus
- Prefer reusable signatures for libraries, runtimes, ABIs, protocols, and containers
- Target/vendor-specific data is welcome when confirmed and useful beyond one ephemeral session
- Firmware is a first-class use case, not the boundary of the corpus

## What Belongs Here

| Directory | Purpose | Examples |
|-----------|---------|----------|
| `zigns/` | Library function signatures | libc, musl, Android NDK, Windows SDK |
| `magic/` | File format signatures | Headers and file/container markers r2 lacks |
| `format/` | Structure definitions | `pf` templates for binary/container structures |
| `types/` | Type definitions | C headers for ABI, library, platform, and target structures |
| `tool/` | Content generators | Scripts that produce the above |
| `radare2rc` | Sensible defaults | Display/analysis settings |

## What Doesn't Belong

- **Wrappers** - Use r2 directly
- **Aliases** - Learn real commands
- **Duplicate signatures** - Check r2 first: `r2 -qc '/m' file`
- **Complex tools** - If it needs tests, it's too complex
- **Large binaries** - Generate locally, commit only the output data

## Decision Process

1. Does r2 already do this? → **Don't add**
2. Is it a file/container signature? → `magic/`
3. Is it a library signature? → `zigns/`
4. Is it a structure? → `format/` or `types/`
5. Does it generate any of the above? → `tool/`
6. Is it complex? → **Simplify or don't add**

## Tool Standards

Keep tools simple:
- Single-file Python or shell scripts
- Self-documenting (`--help`)
- No external dependencies beyond r2pipe
- Readable in 5 minutes

## Structure

```
~/.local/share/radare2/   (standalone corpus checkout)
├── magic/                 # → ~/.local/share/radare2/magic/
├── format/                # → ~/.local/share/radare2/format/
├── types/                 # → ~/.local/share/radare2/types/
├── zigns/                 # → ~/.local/share/radare2/zigns/
│   ├── tiers.json           # tier taxonomy (core/vendor/debian-large/windows-large)
│   ├── android/             # vendor tier
│   ├── cisco-ios/           # vendor tier
│   ├── debian/              # debian-large tier (amd64/arm64/armhf/i386)
│   ├── dji/                 # vendor tier
│   ├── embedded/            # core tier (FreeRTOS + Newlib Cortex-M)
│   ├── glibc/               # core tier (glibc arm32/arm64/x86)
│   ├── go/                  # vendor tier
│   ├── juniper/             # vendor tier
│   ├── macos/               # vendor tier (libSystem + libm)
│   ├── musl/                # core tier
│   ├── openwrt/             # core tier
│   ├── uclibc/              # core tier (mips32/64, arm32, arm64)
│   ├── vxworks/             # vendor tier
│   ├── windows/             # windows-large tier
│   └── sessions/            # local only — written during analysis
├── profiles/              # → ~/.local/share/radare2/profiles/
│   └── libc/                # libc sub-profiles (sourced by vendor profiles)
├── scripts/               # → ~/.local/share/radare2/scripts/
│   └── windows-sinks.r2     # PE security sink labeler (sourced by windows profiles)
├── symbols/               # → ~/.local/share/radare2/symbols/
├── modality/              # → ~/.local/share/radare2/modality/  (angr/Z3 bridge source)
├── tool/                  # Content generators (run from repo, not installed)
├── coverage.json          # Arch/vendor coverage matrix
├── TODO.md                # Open work items
└── docs/                  # Protocol RE notes and workflow references
```
