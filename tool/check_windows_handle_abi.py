#!/usr/bin/env python3
"""Static check: Win32 HANDLE/SIZE_T declarations in shared Windows type headers.

Loads types/windows/{functions.h,win32-security-sinks.h} into r2 against pinned
PE samples and checks the loaded signatures (not the header text). Pointer-width
arguments must be 8 bytes on PE32+ and 4 bytes on PE32; DWORD/int must stay 4.
No fixture is executed and no calling convention or runtime claim is made.
"""
import json
import subprocess
import sys
from pathlib import Path

CORPUS = Path(__file__).resolve().parent.parent
HEADERS = (CORPUS / "types/windows/functions.h", CORPUS / "types/windows/win32-security-sinks.h")
SAMPLES = {
    "win64": (Path("/tmp/r2corpus-win-ndk.n3yig8/kernel32-x64.dll"), 8),
    "win32": (Path("/tmp/r2corpus-win-ndk.n3yig8/kernel32-x86.dll"), 4),
    "git64": (Path("/tmp/r2corpus-fresh/gitwin/ucrt64/bin/git.exe"), 8),
}
# api -> (pointer-width return?, [(arg_index, pointer-width?)])
P, D = True, False
EXPECT = {
    "CreateFileA": (P, [(0, P), (1, D), (2, D), (3, P), (4, D), (5, D), (6, P)]),
    "CreateFileW": (P, [(0, P), (1, D), (2, D), (3, P), (4, D), (5, D), (6, P)]),
    "ReadFile": (D, [(0, P), (1, P), (2, D), (3, P), (4, P)]),
    "WriteFile": (D, [(0, P), (1, P), (2, D), (3, P), (4, P)]),
    "CloseHandle": (D, [(0, P)]),
    "CreateThread": (P, [(0, P), (1, P), (2, P), (3, P), (4, D), (5, P)]),
    "GetCurrentProcess": (P, []),
    "HeapAlloc": (P, [(0, P), (1, D), (2, P)]),
    "LoadLibraryA": (P, [(0, P)]),
    "CreateRemoteThread": (P, [(0, P), (1, P), (2, P), (3, P), (4, P), (5, D), (6, P)]),
    "SetWindowsHookExA": (P, [(0, D), (1, P), (2, P), (3, D)]),
    "ShellExecuteA": (P, [(0, P), (1, P), (2, P), (3, P), (4, P), (5, D)]),
    "recv": (D, [(0, P), (1, P), (2, D), (3, D)]),
}
POINTER_TYPES = {"void *", "char *", "size_t"}


def r2_types(sample):
    cmds = "".join(f"to {h}; " for h in HEADERS) + "tfj"
    p = subprocess.run(["r2", "-NN", "-q", "-e", "scr.color=0", "-c", cmds, str(sample)],
                       capture_output=True, text=True, check=False)
    out = p.stdout
    if p.returncode or "{" not in out:
        raise RuntimeError((p.stderr or out).strip()[:200])
    return {x["name"]: x for x in json.loads(out[out.index("{"):])["types"]}


def main():
    failures, checked = [], 0
    for label, (sample, ptr) in SAMPLES.items():
        if not sample.exists():
            failures.append(f"missing sample {sample}")
            continue
        got = r2_types(sample)
        for api, (ret_ptr, args) in EXPECT.items():
            fn = got.get(api)
            checked += 1
            if fn is None:
                failures.append(f"{label}: {api} not loaded")
                continue
            if (fn["ret"] in POINTER_TYPES) != ret_ptr:
                failures.append(f"{label}: {api} ret {fn['ret']}")
            if len(fn["args"]) != len(args):
                failures.append(f"{label}: {api} argc {len(fn['args'])} != {len(args)}")
                continue
            for i, (_, is_ptr) in enumerate(args):
                a = fn["args"][i]
                want = ptr if is_ptr else 4
                if a["size"] != want:
                    failures.append(f"{label}: {api}[{i}] {a['type']} size {a['size']} != {want}")
                if is_ptr and a["type"] not in POINTER_TYPES:
                    failures.append(f"{label}: {api}[{i}] pointer width but type {a['type']}")
    print(json.dumps({"checked": checked, "failures": failures}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
