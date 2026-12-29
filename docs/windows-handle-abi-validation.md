# Windows HANDLE width validation

Issue: `r2corpus-9jg`.

## Scope

`types/windows/functions.h` and `types/windows/win32-security-sinks.h` are
loaded by the `windows-x64.r2`, `windows-x86.r2`, and `windows-arm64.r2`
profiles (and by `dji-assistant-win32.r2` for `functions.h`). In these shared
headers `long` is 4 bytes in r2, so handle, `SIZE_T`, `DWORD_PTR`, and
`HANDLE`-returning APIs declared with `long` had 32-bit arguments and returns
even on PE32+. They now use `void *` for handles/pointers and `size_t` for
sizes/counts. `int`/`DWORD` arguments remain 32-bit. `ShellExecuteA/W` returns `void *` (HINSTANCE is pointer-width on Win64).

Changed APIs include `CreateFileA/W`, `ReadFile`, `WriteFile`, `CloseHandle`,
`SetFilePointer`, `FindFirstFileA`, `FindNextFileA`, `FindClose`,
`HeapCreate/Destroy/Alloc/ReAlloc/Free/Size`, `GetProcessHeap`,
`LocalAlloc/ReAlloc`, `GlobalAlloc/ReAlloc`, `OpenProcess`,
`TerminateProcess`, `GetExitCodeProcess`, `GetCurrentProcess`,
`CreateThread`, `OpenThread`, `GetCurrentThread`, `WaitForSingleObject`,
`CreateMutexA`, `CreateEventA`, `CreateSemaphoreA`, `ReleaseMutex`,
`ReleaseSemaphore`, `SetEvent`, `ResetEvent`, `LoadLibraryA/W/ExA`,
`FreeLibrary`, `GetProcAddress`, `GetModuleHandleA/W`, `GetModuleFileNameA`,
registry handle APIs, token/impersonation APIs, `CreateRemoteThread`,
`SetWindowsHookExA/W`, and Winsock receive functions. `malloc`/`calloc`/
`realloc`, `memcpy`/`memmove`/`strn*`, `snprintf` and `HeapAlloc` in the
security-sinks header now use `size_t`.

## Check

`tool/check_windows_handle_abi.py` loads both headers into r2 on the pinned
`kernel32-x64.dll` (`0ef1d5fb…`), `kernel32-x86.dll` (`02947a75…`), and fresh
Git for Windows MinGit 2.56.1.2 `ucrt64/bin/git.exe`
(`e7a4965b…`). It asserts loaded argument sizes, pointer-width types, return
types, and argument counts (36 API/sample checks, `docs/evidence/windows-handle-abi.json`).
The check is opt-in (not in `run-corpus-checks.py`).

A compiler cross-check with `clang --target=x86_64-pc-windows-msvc -S -O0`
for `CloseHandle` and `CreateFileA` shows the x64 MS ABI uses `rcx`/`rdx`/`r8`
registers, while `i686-pc-windows-msvc` uses stack/ecx arguments; this is
ABI context only, not a runtime or calling-convention claim for r2's
`tfj` output. The separate `r2corpus-9to` issue tracks the `cdecl`/stack
rendering seen in r2 6.2.7.

## Not changed

- No profile, zignature, or `.sdata` files were edited.
- `types/windows/structs.h` and `types/windows/constants.h` were not audited.
- Other `long`-sized CRT declarations and Win32 APIs not listed above remain
  as they were; this is a scoped handle/size fix, not a full Win32 ABI audit.
- No runtime, loader, or Windows ABI enforcement claim is made.
