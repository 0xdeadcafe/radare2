/*
 * win32-security-sinks.h -- Dangerous Windows API function signatures
 *
 * Focused subset of Windows API annotated for security research.
 * Includes: command execution, code injection, unsafe string ops,
 *           format string sinks, network receive, allocators.
 *
 * Usage:
 *   to types/windows/win32-security-sinks.h
 *   tfc WinExec          # show prototype
 *   aaft                 # apply to r2 functions after aa + z/
 */

/* ============================================================================
 * CMD -- Process / Command execution
 * ============================================================================ */

/* SINK: trivial command injection -- no shell escaping */
int WinExec(char *lpCmdLine, int uCmdShow);

/* SINK: process creation -- check lpCommandLine and lpApplicationName */
int CreateProcessA(
    char *lpApplicationName,
    char *lpCommandLine,
    void *lpProcessAttributes,
    void *lpThreadAttributes,
    int bInheritHandles,
    int dwCreationFlags,
    void *lpEnvironment,
    char *lpCurrentDirectory,
    void *lpStartupInfo,
    void *lpProcessInformation
);
int CreateProcessW(
    void *lpApplicationName,
    void *lpCommandLine,
    void *lpProcessAttributes,
    void *lpThreadAttributes,
    int bInheritHandles,
    int dwCreationFlags,
    void *lpEnvironment,
    void *lpCurrentDirectory,
    void *lpStartupInfo,
    void *lpProcessInformation
);

/* SINK: shell execute -- parameter / path injection */
void *ShellExecuteA(void *hwnd, char *lpOperation, char *lpFile, char *lpParameters, char *lpDirectory, int nShowCmd);
void *ShellExecuteW(void *hwnd, void *lpOperation, void *lpFile, void *lpParameters, void *lpDirectory, int nShowCmd);

/* SINK: CRT system call -- trivial shell injection */
int system(char *command);
int _wsystem(void *command);
void *popen(char *command, char *type);
void *_popen(char *command, char *type);

/* ============================================================================
 * LOAD -- DLL / Code injection
 * ============================================================================ */

/* SINK: DLL hijacking if lpLibFileName is user-influenced */
void *LoadLibraryA(char *lpLibFileName);
void *LoadLibraryW(void *lpLibFileName);
void *LoadLibraryExA(char *lpLibFileName, void *hFile, int dwFlags);
void *LoadLibraryExW(void *lpLibFileName, void *hFile, int dwFlags);

/* Memory API declarations are in windows/functions.h, loaded by the profiles. */
void *CreateRemoteThread(void *hProcess, void *lpThreadAttributes, size_t dwStackSize, void *lpStartAddress, void *lpParameter, int dwCreationFlags, void *lpThreadId);

/* SINK: global hook -- keylogger / injection */
void *SetWindowsHookExA(int idHook, void *lpfn, void *hmod, int dwThreadId);
void *SetWindowsHookExW(int idHook, void *lpfn, void *hmod, int dwThreadId);

/* ============================================================================
 * COPY -- Unsafe string / memory copy (stack/heap overflow)
 * ============================================================================ */

/* SINK: unbounded copies -- most common CVE primitive */
char *strcpy(char *dest, char *src);
char *strcat(char *dest, char *src);
void *gets(char *str);

/* Win32 ANSI unsafe string ops */
char *lstrcpyA(char *lpString1, char *lpString2);
char *lstrcatA(char *lpString1, char *lpString2);
int lstrcmpA(char *lpString1, char *lpString2);
int lstrcmpiA(char *lpString1, char *lpString2);

/* Win32 Unicode unsafe string ops */
void *lstrcpyW(void *lpString1, void *lpString2);
void *lstrcatW(void *lpString1, void *lpString2);
int lstrcmpW(void *lpString1, void *lpString2);
int lstrcmpiW(void *lpString1, void *lpString2);

/* CRT safe-but-bounded copies (check dest size is validated) */
char *strncpy(char *dest, char *src, size_t count);
char *strncat(char *dest, char *src, size_t count);
int strncmp(char *str1, char *str2, size_t count);

/* Memory copies -- check size argument comes from trusted source */
void *memcpy(void *dest, void *src, size_t count);
void *memmove(void *dest, void *src, size_t count);
void *RtlCopyMemory(void *Destination, void *Source, size_t Length);
void *RtlMoveMemory(void *Destination, void *Source, size_t Length);

/* ============================================================================
 * FMT -- Format string sinks
 * ============================================================================ */

/* SINK: no bounds + format string -- CVE-class double vulnerability */
int sprintf(char *buffer, char *format, ...);
int vsprintf(char *buffer, char *format, void *argptr);
int swprintf(void *buffer, void *format, ...);

/* Win32 format string sinks */
int wsprintf(char *lpOut, char *lpFmt, ...);
int wvsprintf(char *lpOut, char *lpFmt, void *arglist);

/* Bounded but still format-string-vulnerable */
int snprintf(char *str, size_t size, char *format, ...);
int _snprintf(char *buffer, size_t count, char *format, ...);
int _vsnprintf(char *buffer, size_t count, char *format, void *argptr);

/* ============================================================================
 * NET -- Network receive (primary attack surface entry points)
 * ============================================================================ */

/* SINK: TCP receive -- trace forward to find parser */
int recv(void *s, char *buf, int len, int flags);
int recvfrom(void *s, char *buf, int len, int flags, void *from, void *fromlen);

/* Winsock overlapped receive */
int WSARecv(void *s, void *lpBuffers, int dwBufferCount, void *lpNumberOfBytesRecvd, void *lpFlags, void *lpOverlapped, void *lpCompletionRoutine);
int WSARecvFrom(void *s, void *lpBuffers, int dwBufferCount, void *lpNumberOfBytesRecvd, void *lpFlags, void *lpFrom, void *lpFromlen, void *lpOverlapped, void *lpCompletionRoutine);

/* WinInet / WinHTTP receive */
int InternetReadFile(void *hFile, void *lpBuffer, int dwNumberOfBytesToRead, void *lpdwNumberOfBytesRead);
int WinHttpReadData(void *hRequest, void *lpBuffer, int dwNumberOfBytesToRead, void *lpdwNumberOfBytesRead);

/* ============================================================================
 * HEAP -- Allocators (integer overflow in size argument)
 * ============================================================================ */

void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void *HeapAlloc(void *hHeap, int dwFlags, size_t dwBytes);
void *HeapReAlloc(void *hHeap, int dwFlags, void *lpMem, size_t dwBytes);
void *LocalAlloc(int uFlags, size_t uBytes);
void *GlobalAlloc(int uFlags, size_t uBytes);
void *CoTaskMemAlloc(size_t cb);

/* ============================================================================
 * AUTH -- Authentication functions (check return value usage)
 * ============================================================================ */

int LogonUserA(char *lpszUsername, char *lpszDomain, char *lpszPassword, int dwLogonType, int dwLogonProvider, void *phToken);
int LogonUserW(void *lpszUsername, void *lpszDomain, void *lpszPassword, int dwLogonType, int dwLogonProvider, void *phToken);

/* CryptAPI signature verification -- auth bypass if return ignored */
int CryptVerifySignature(void *hHash, void *pbSignature, int dwSigLen, void *hPubKey, void *sDescription, int dwFlags);
int CryptVerifySignatureA(void *hHash, void *pbSignature, int dwSigLen, void *hPubKey, char *sDescription, int dwFlags);
int CryptVerifySignatureW(void *hHash, void *pbSignature, int dwSigLen, void *hPubKey, void *sDescription, int dwFlags);

/* Comparison functions -- timing-safe versions should be used for secrets */
int memcmp(void *buf1, void *buf2, size_t count);
int strcmp(char *str1, char *str2);
int stricmp(char *str1, char *str2);
int lstrcmpA(char *lpString1, char *lpString2);
int lstrcmpiA(char *lpString1, char *lpString2);
