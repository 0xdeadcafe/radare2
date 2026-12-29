#!/usr/bin/env python3
"""Convert a Windows C header of function prototypes into a radare2 type sdb.

r2's `to <file.h>` C parser always stores function types with cc=cdecl and
args laid out on the stack, which silently downgrades the builtin
types-x86-windows-64.sdb entries (func.X.cc=ms, args in rcx/rdx/r8/r9).
`tos <file.sdb>` (r_anal_types_load_sdb) keeps the calling convention
encoded in the sdb keys, so a function loaded from an sdb stays cc=ms.

This tool parses `types/windows/functions.h` and writes one sdb per
calling convention with keys matching the builtin database:

    func.NAME.arg.N=TYPE,argname
    func.NAME.args=N
    func.NAME.cc=ms          (x64/arm64)  or  cc=stdcall (x86)
    func.NAME.ret=TYPE

Usage:
    generate-windows-type-sdb.py --arch x64      # write functions-x64.sdb
    generate-windows-type-sdb.py --arch x86      # write functions-x86.sdb
    generate-windows-type-sdb.py --arch x64 --check   # exit 1 if stale
    generate-windows-type-sdb.py --arch x64 --stdout  # print the sdb
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "types/windows/functions.h"
# 64-bit Windows (x64 and arm64) use the Microsoft calling convention (ms);
# 32-bit x86 Windows uses stdcall. The builtin types-x86-windows-32.sdb stores
# cc=stdcall for the same functions.
TARGETS = {
    "x64": ("types/windows/functions-x64.sdb", "ms"),
    "x86": ("types/windows/functions-x86.sdb", "stdcall"),
}

DECL = re.compile(r"^\s*([\w\*][\w \*]*?[\s\*])(\w+)\s*\(([^()]*)\)\s*;", re.M)


def strip_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def parse_header(path: Path):
    """Yield (ret, name, [(type, name), ...]) for each prototype, in order."""
    text = strip_comments(path.read_text(encoding="utf-8"))
    for match in DECL.finditer(text):
        ret = " ".join(match.group(1).split())
        name = match.group(2)
        params = match.group(3).strip()
        args = []
        if params and params != "void":
            for param in params.split(","):
                param = param.strip()
                if not param:
                    continue
                # The argument name is the trailing identifier; everything
                # before it (including '*' and qualifiers) is the type.
                match = re.match(r"^(.*?[\s\*])(\w+)$", param)
                if match:
                    arg_type = match.group(1).strip()
                    args.append((arg_type, match.group(2)))
                else:
                    args.append((param, f"arg{len(args)}"))
        yield ret, name, args


def to_sdb(path: Path, cc: str) -> str:
    lines = []
    seen = set()
    for ret, name, args in parse_header(path):
        if name in seen:
            continue
        seen.add(name)
        lines.append(f"func.{name}.args={len(args)}")
        lines.append(f"func.{name}.cc={cc}")
        lines.append(f"func.{name}.ret={ret}")
        for index, (arg_type, arg_name) in enumerate(args):
            lines.append(f"func.{name}.arg.{index}={arg_type},{arg_name}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--header", type=Path, default=HEADER)
    parser.add_argument("--arch", choices=sorted(TARGETS), default="x64")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()

    default_output, cc = TARGETS[args.arch]
    output = args.output or (ROOT / default_output)
    data = to_sdb(args.header, cc)
    if args.stdout:
        sys.stdout.write(data)
        return 0
    if args.check:
        if not output.exists() or output.read_text(encoding="utf-8") != data:
            print(f"{output} is stale; run {Path(__file__).name}", file=sys.stderr)
            return 1
        return 0
    output.write_text(data, encoding="utf-8")
    print(f"wrote {output} ({data.count('func.')} functions, cc={cc})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
