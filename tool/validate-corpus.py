#!/usr/bin/env python3
"""validate-corpus.py — Cross-check r2 corpus consistency.

Check corpus references and metadata without loading files in Radare2.
The corpus root is detected from this script's location. Routing is external
and checked only when an AETHER config is supplied explicitly.

Usage:
    python3 tool/validate-corpus.py
    python3 tool/validate-corpus.py --json
    python3 tool/validate-corpus.py --profiles-config /path/to/aether/scripts/profiles_config.json
"""

import argparse
import json
import sys
from pathlib import Path

# ── Locate corpus root ────────────────────────────────────────────────────────

SCRIPT_DIR   = Path(__file__).resolve().parent          # skel/.local/share/radare2/tool/
CORPUS_ROOT  = SCRIPT_DIR.parent                        # skel/.local/share/radare2/
PROFILES_DIR = CORPUS_ROOT / "profiles"
ZIGNS_DIR    = CORPUS_ROOT / "zigns"
SYMBOLS_DIR  = CORPUS_ROOT / "symbols"
TYPES_DIR    = CORPUS_ROOT / "types"
MAGIC_DIR    = CORPUS_ROOT / "magic"

COVERAGE_JSON   = CORPUS_ROOT / "coverage.json"
SESSION_INDEX   = ZIGNS_DIR / "sessions" / "index.json"

ERRORS   = []
WARNINGS = []


def err(msg):  ERRORS.append(msg)
def warn(msg): WARNINGS.append(msg)
def ok(msg):   pass  # Could collect passing checks if needed


# ── Check 1: profiles_config.json references valid profile files ──────────────

_ARCH_COMPAT = {
    "arm": {"arm"},       # r2 uses asm.arch=arm for both ARM32 and AArch64
    "aarch64": {"arm"},
    "arm64": {"arm"},
    "mips": {"mips"},
    "mipsel": {"mips"},  # endianness is cfg.bigendian, not asm.arch
    "x86": {"x86"},
    "x86_64": {"x86"},
    "ppc": {"ppc"},
    "powerpc": {"ppc"},
}


def _profile_text_with_sources(profile_path: Path, seen=None) -> str:
    """Return profile text plus same-corpus profiles sourced via `. /.../profiles/foo.r2`."""
    if seen is None:
        seen = set()
    if profile_path in seen or not profile_path.exists():
        return ""
    seen.add(profile_path)
    text = profile_path.read_text(errors="replace")
    chunks = [text]
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith(". ") or line.startswith("#"):
            continue
        token = line[2:].split()[0]
        marker = "/profiles/"
        if marker in token:
            rel = token.split(marker, 1)[1]
            chunks.append(_profile_text_with_sources(PROFILES_DIR / rel, seen))
    return "\n".join(chunks)


def _forced_asm_arch(profile_path: Path) -> str | None:
    for raw in _profile_text_with_sources(profile_path).splitlines():
        line = raw.strip()
        if line.startswith("#"):
            continue
        if line.startswith("e asm.arch="):
            return line.split("=", 1)[1].split()[0].strip()
    return None


def check_profiles_config(config_path: Path):
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        err(f"Cannot read routing config {config_path}: {exc}")
        return
    if not isinstance(cfg, dict):
        err(f"{config_path}: routing config must be an object")
        return

    sections = ("arch_profiles", "vendor_profiles", "libc_profiles", "windows_profiles")
    for section in sections:
        routes = cfg.get(section, {})
        if not isinstance(routes, dict) or any(not isinstance(v, str) or not v for v in routes.values()):
            err(f"{config_path}: {section} must map route keys to profile filenames")
            return

    for section in sections:
        for key, profile_file in cfg.get(section, {}).items():
            rel = Path(profile_file)
            path = PROFILES_DIR / rel
            if rel.is_absolute() or ".." in rel.parts or rel.suffix != ".r2" or not path.resolve().is_relative_to(PROFILES_DIR.resolve()):
                err(f"profiles_config.json [{section}] {key!r} → {profile_file!r}: expected a path inside profiles/")
                continue
            if not path.is_file():
                err(f"profiles_config.json [{section}] {key!r} → {profile_file!r}  ← FILE NOT FOUND")
                continue

            expected_arch = key.split("/", 1)[0].lower()
            forced_arch = _forced_asm_arch(path)
            allowed = _ARCH_COMPAT.get(expected_arch)
            if forced_arch and allowed and forced_arch not in allowed:
                err(
                    f"profiles_config.json [{section}] {key!r} → {profile_file!r} "
                    f"forces asm.arch={forced_arch!r}, expected one of {sorted(allowed)!r}"
                )
    check_arch_defaults(cfg)


# ── Check 2: coverage.json sanity ────────────────────────────────────────────

def check_coverage():
    if not COVERAGE_JSON.exists():
        warn(f"coverage.json missing: {COVERAGE_JSON}")
        return

    try:
        cov = json.loads(COVERAGE_JSON.read_text())
    except (OSError, ValueError) as exc:
        err(f"coverage.json: {exc}")
        return
    if not isinstance(cov, dict):
        err("coverage.json: expected an object of coverage rows")
        return
    for key, entry in cov.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("profile", False), bool):
            err(f"coverage.json {key!r}: expected a row with a boolean profile field")
            continue
        vendor   = entry.get("vendor", "")
        has_prof = entry.get("profile", False)
        has_syms = entry.get("symbols", False)

        profile = entry.get("profile_path")
        if has_prof:
            rel = Path(profile) if isinstance(profile, str) else Path()
            path = PROFILES_DIR / rel
            if (rel.is_absolute() or ".." in rel.parts or rel.suffix != ".r2"
                    or not path.resolve().is_relative_to(PROFILES_DIR.resolve()) or not path.is_file()):
                err(f"coverage.json {key!r}: profile=true needs an existing profile_path under profiles/")
            if entry.get("profile_scope") not in ("direct", "fallback", "libc-layer"):
                err(f"coverage.json {key!r}: profile=true needs a profile_scope")
        elif profile is not None:
            err(f"coverage.json {key!r}: profile_path is only allowed with profile=true")

        evidence = entry.get("evidence", {})
        if not isinstance(evidence, dict):
            err(f"coverage.json {key!r}: evidence must be an object")
            continue
        for stage, reference in evidence.items():
            if stage not in ("load", "semantic", "scoped"):
                err(f"coverage.json {key!r}: unknown evidence stage {stage!r}")
            if reference is None:
                continue
            filename, separator, anchor = reference.partition("#") if isinstance(reference, str) else ("", "", "")
            rel = Path(filename)
            path = CORPUS_ROOT / rel
            if (not has_prof or rel.parts[:1] != ("docs",) or ".." in rel.parts
                    or not path.resolve().is_relative_to((CORPUS_ROOT / "docs").resolve()) or not path.is_file()):
                err(f"coverage.json {key!r}: invalid {stage} evidence reference {reference!r}")
            elif separator:
                # Stable explicit IDs avoid depending on a particular Markdown renderer's slug rules.
                try:
                    anchors = path.read_text(encoding="utf-8").splitlines()
                except (OSError, UnicodeError):
                    anchors = []
                if not anchor or f'<a id="{anchor}"></a>' not in anchors:
                    err(f"coverage.json {key!r}: missing {stage} evidence anchor {reference!r}")

        if has_syms:
            sym_vendor_dir = SYMBOLS_DIR / vendor
            if not sym_vendor_dir.exists():
                warn(f"coverage.json {key!r}: symbols=true but symbols/{vendor}/ does not exist")


# ── Check 3: profile references resolve inside the corpus ────────────────────

def _profile_type_path(command: str) -> str:
    path = command[3:].strip().removeprefix("\\")
    return path.removeprefix("~/.local/share/radare2/types/").removeprefix("~/.local/share/radare2/")


def check_profile_references():
    for profile in sorted(PROFILES_DIR.rglob("*.r2")):
        for lineno, raw in enumerate(profile.read_text(errors="replace").splitlines(), 1):
            line = raw.strip()
            if line.startswith(("f ", "afn ")):
                err(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: keep address labels in reviewed overlays, not profiles")

            setting = line.split("=", 1)[0].rstrip()
            if setting in ("e anal.jmp.tbl", "e bin.plt.resolve"):
                err(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: obsolete r2 setting {setting[2:]!r}")

            # --- zo lines ---
            if line.startswith("zo "):
                zsig_rel = line[3:].strip()
                # Strip leading ~/.local/share/radare2/ if present (absolute form)
                zsig_rel = zsig_rel.replace("~/.local/share/radare2/zigns/", "")
                zsig_path = ZIGNS_DIR / zsig_rel
                if not zsig_path.exists():
                    # r2 zo silently skips missing zsig files, so this is a warning
                    # not a hard error. Missing zsigs are expected for planned corpus
                    # expansions (e.g. debian/i386/ before Batch 2 generation runs).
                    warn(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: zo {zsig_rel!r} ← ZSIG NOT FOUND (run tool/generate-debian-libs-zsig.py to populate)")

            elif line.startswith(". "):
                path = line[2:].strip()
                prefix = "\\~/.local/share/radare2/"
                rel = path.removeprefix(prefix)
                if not path.startswith(prefix) or not rel.startswith(("profiles/", "format/")) or ".." in Path(rel).parts:
                    err(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: include must be a portable corpus profile or format")
                elif not (CORPUS_ROOT / rel).is_file():
                    err(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: include {rel!r} ← FILE NOT FOUND")

            # --- to lines ---
            elif line.startswith("to "):
                if not line[3:].strip().startswith(("\\~/", "/")):
                    err(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: use a full path (escape ~ in home paths)")
                type_rel = _profile_type_path(line)
                type_path = TYPES_DIR / type_rel
                if not type_path.exists():
                    err(f"{profile.relative_to(CORPUS_ROOT)}:{lineno}: to {type_rel!r} ← TYPES FILE NOT FOUND")


# ── Check 4: session zsig index completeness ─────────────────────────────────

def check_session_index():
    if not SESSION_INDEX.exists():
        err(f"session index missing: {SESSION_INDEX}")
        return

    index = json.loads(SESSION_INDEX.read_text())
    sessions_dir = SESSION_INDEX.parent

    # Every .zsig in sessions/ should have an index entry
    for zsig_file in sorted(sessions_dir.glob("*.zsig")):
        key = zsig_file.stem
        if key not in index:
            warn(f"sessions/{zsig_file.name}: no entry in index.json")

    # Every index entry should have a matching .zsig file
    for key, entry in index.items():
        zsig_file = sessions_dir / f"{key}.zsig"
        if not zsig_file.exists():
            err(f"index.json entry {key!r} (binary={entry.get('binary')!r}): .zsig file missing")
        status = entry.get('provenance_status')
        if status not in ('manual-review', 'verified'):
            err(f"sessions/{key}: declare provenance_status as manual-review or verified")
        elif status == 'verified' and not zsig_file.with_suffix('.provenance.json').is_file():
            err(f"sessions/{key}: verified entry is missing its provenance sidecar")

    # Quality warnings for low named_pct
    for key, entry in index.items():
        if "named_pct" not in entry:
            # Compute from zsig binary content via strings heuristic
            zsig_file = sessions_dir / f"{key}.zsig"
            if zsig_file.exists():
                import subprocess as _sp
                r = _sp.run(["strings", str(zsig_file)], capture_output=True, text=True)
                total, unnamed = 0, 0
                for line in r.stdout.splitlines():
                    if line.startswith("zign|"):
                        parts = line.split("|", 3)
                        if len(parts) >= 3:
                            total += 1
                            if parts[2].startswith(("fcn.", "sub.")):
                                unnamed += 1
                pct = round((1 - unnamed / max(total, 1)) * 100)
                warn(f"sessions/{key}: missing named_pct in index.json "
                     f"(computed from zsig: {pct}% named, {total} entries) — "
                     f"run corpus_commit.py to persist")
            else:
                warn(f"sessions/{key}: missing named_pct field in index.json")
            continue
        pct = entry.get("named_pct", 100)
        if pct == 0:
            pass   # explicitly zeroed = intentionally archived (all fcn.*, retained for index integrity)
        elif pct < 50:
            warn(f"sessions/{key}.zsig: only {pct}% named functions (consider pruning fcn.* entries)")
        elif pct < 80:
            warn(f"sessions/{key}.zsig: {pct}% named functions (acceptable but pruning fcn.* would help)")


# ── Check 5: zsig directory / profile symmetry ────────────────────────────────

def check_zsig_coverage():
    # Every types/ vendor dir should correspond to at least one profile that loads it
    # Exceptions: directories that intentionally have no headers yet (with README explaining why)
    KNOWN_EMPTY = {
        "embedded",   # DWARF extraction produced void/void sigs — README explains; zsigs exist
    }
    for vendor_dir in sorted(TYPES_DIR.iterdir()):
        if not vendor_dir.is_dir() or vendor_dir.name == "__pycache__":
            continue
        vendor = vendor_dir.name
        if vendor in KNOWN_EMPTY:
            continue
        # Check whether any .h file exists (skip pure-README dirs)
        headers = list(vendor_dir.rglob("*.h"))
        if not headers:
            continue  # nothing to load
        # Check whether any profile loads types from this vendor
        found = False
        for profile in PROFILES_DIR.rglob("*.r2"):
            commands = (raw.strip() for raw in profile.read_text(errors="replace").splitlines())
            if any(_profile_type_path(line).startswith(f"{vendor}/") for line in commands if line.startswith("to ")):
                found = True
                break
        if not found:
            warn(f"types/{vendor}/: no profile loads these types (aaft will be blind)")


# ── Check 6: magic files valid syntax (basic) ─────────────────────────────────

def check_magic_files():
    for mf in sorted(MAGIC_DIR.glob("*.magic")):
        text = mf.read_text(errors="replace")
        lineno = 0
        for raw in text.splitlines():
            lineno += 1
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # Basic: first non-comment line of a rule starts with a digit or '>'
            # (continuation lines start with '>')
            # This is a shallow check — just look for obviously broken entries
            if not (line[0].isdigit() or line[0] == ">"):
                warn(f"{mf.name}:{lineno}: unexpected first char {line[0]!r}: {line[:60]}")
                break  # one warning per file is enough


# ── Check 7: dead type headers (exist but no profile loads them) ─────────────

def check_dead_types():
    """Warn about .h files in types/ that no profile references."""
    referenced = set()
    for profile in PROFILES_DIR.rglob("*.r2"):
        for raw in profile.read_text(errors="replace").splitlines():
            line = raw.strip()
            if line.startswith("to "):
                referenced.add(_profile_type_path(line))

    for h_file in sorted(TYPES_DIR.rglob("*.h")):
        rel = str(h_file.relative_to(TYPES_DIR))
        if rel not in referenced:
            warn(f"types/{rel}: exists but no profile loads it (dead header)")


# ── Report ────────────────────────────────────────────────────────────────────

def check_arch_defaults(cfg: dict):
    """Verify profiles_config.json arch routing is sane.

    Guards against regressions of the Batch 1 bugs:
    - arm/32 with no default (most common embedded arch silently unprovisioned)
    - Windows PE profile as arch default for a Linux/ELF arch
    - High-value libc overrides missing (arm/32/glibc, x86/32/glibc, etc.)
    """
    arch_profiles = cfg.get("arch_profiles", {})
    libc_profiles  = cfg.get("libc_profiles", {})
    windows_profiles = cfg.get("windows_profiles", {})

    # Rule 1: arm/32 must have a default (most common embedded firmware arch)
    if "arm/32" not in arch_profiles:
        err("profiles_config.json: arch_profiles missing 'arm/32' default — "
            "ARM32 ELF binaries (most embedded firmware) get no types/zsigs")

    # Rule 2: no Linux/ELF arch default should route to a Windows PE profile
    windows_profile_names = set(windows_profiles.values())
    for key, profile_file in arch_profiles.items():
        if profile_file in windows_profile_names or Path(profile_file).name.startswith("windows-"):
            err(f"profiles_config.json: arch_profiles[{key!r}] = {profile_file!r} "
                f"routes to a Windows PE profile — Linux ELF binaries get wrong analysis")

    # Rule 3: high-value libc overrides must be present
    HIGH_VALUE_LIBC = [
        ("arm/32/glibc",  "ARM32 glibc firmware (Cobham, Furuno, Intellian, Navico)"),
        ("arm/32/uclibc", "ARM32 uClibc firmware (Supermicro BMC, Buildroot devices)"),
        ("x86/32/glibc",  "Linux i386 glibc firmware (older NAS, routers)"),
        ("x86/64/glibc",  "Linux x86-64 glibc userland (server daemons, CTF)"),
        ("arm/64/glibc",  "AArch64 glibc (Raspberry Pi OS 64-bit, server ARM64)"),
        ("arm/64/uclibc", "AArch64 uClibc (OpenWrt AArch64 targets)"),
    ]
    for key, description in HIGH_VALUE_LIBC:
        if key not in libc_profiles:
            err(f"profiles_config.json: libc_profiles missing {key!r} — "
                f"{description} won't get libc zsigs loaded")


def check_orphaned_zsigs():
    """Warn about zsig files not referenced by any profile.

    Exceptions:
    - sessions/   : corpus session zsigs, loaded dynamically by aether_r2profile.py
    - windows/    : large Windows MFC/ATL/vcamp library set; available for manual
                    'zo windows/x64/vs20xx-mfc140.zsig' use; not auto-loaded because
                    most PE targets don't link MFC. See windows-x64.r2 for the
                    auto-loaded subset.
    """
    import re
    all_refs: set[str] = set()
    for profile in PROFILES_DIR.rglob("*.r2"):
        for m in re.finditer(r"^zo\s+(\S+)",
                             profile.read_text(errors="replace"), re.MULTILINE):
            all_refs.add(m.group(1))

    for zsig in sorted(ZIGNS_DIR.rglob("*.zsig")):
        rel = str(zsig.relative_to(ZIGNS_DIR))
        # Intentional exemptions
        if rel.startswith("sessions/"):
            continue
        if rel.startswith("windows/"):
            continue   # manual-use extras; not a corpus quality issue
        if rel not in all_refs:
            size_kb = zsig.stat().st_size // 1024
            warn(f"zsig not referenced by any profile: {rel}  ({size_kb} KB) "
                 f"\u2014 add zo to a profile or document as manual-use")


def main():
    ap = argparse.ArgumentParser(description="Validate r2 corpus consistency")
    ap.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    ap.add_argument("--fix", action="store_true", help="Reserved; makes no changes")
    ap.add_argument("--profiles-config", type=Path, metavar="PATH", help="Also check this AETHER routing config")
    args = ap.parse_args()

    if args.profiles_config is not None:
        check_profiles_config(args.profiles_config)
    check_coverage()
    check_profile_references()
    check_session_index()
    check_zsig_coverage()
    check_magic_files()
    check_dead_types()
    check_orphaned_zsigs()

    if args.json:
        print(json.dumps({"errors": ERRORS, "warnings": WARNINGS}, indent=2))
    else:
        if args.profiles_config is None:
            print("Corpus references checked; AETHER routing skipped (use --profiles-config PATH).")
        width = 78
        if ERRORS:
            print(f"\n{'─'*width}")
            print(f"  ERRORS ({len(ERRORS)})")
            print(f"{'─'*width}")
            for e in ERRORS:
                print(f"  ✗ {e}")
        if WARNINGS:
            print(f"\n{'─'*width}")
            print(f"  WARNINGS ({len(WARNINGS)})")
            print(f"{'─'*width}")
            for w in WARNINGS:
                print(f"  ! {w}")
        if not ERRORS and not WARNINGS:
            print("  ✓ Corpus is consistent — no issues found.")
        else:
            total = len(ERRORS) + len(WARNINGS)
            print(f"\n  {len(ERRORS)} error(s), {len(WARNINGS)} warning(s)  [{total} total]")

    sys.exit(1 if ERRORS else 0)


if __name__ == "__main__":
    main()
