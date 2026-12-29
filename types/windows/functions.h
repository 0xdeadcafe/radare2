/*
 * Windows API function signatures for radare2
 *
 * Usage: to types/windows/functions.h
 *        tf                    # List all functions
 *        tfc CreateFileA       # Show function signature
 */

/* ============================================================================
 * File Operations
 * ============================================================================ */

void *CreateFileA(char *lpFileName, int dwDesiredAccess, int dwShareMode, void *lpSecurityAttributes, int dwCreationDisposition, int dwFlagsAndAttributes, void *hTemplateFile);
void *CreateFileW(void *lpFileName, int dwDesiredAccess, int dwShareMode, void *lpSecurityAttributes, int dwCreationDisposition, int dwFlagsAndAttributes, void *hTemplateFile);
int ReadFile(void *hFile, void *lpBuffer, int nNumberOfBytesToRead, void *lpNumberOfBytesRead, void *lpOverlapped);
int WriteFile(void *hFile, void *lpBuffer, int nNumberOfBytesToWrite, void *lpNumberOfBytesWritten, void *lpOverlapped);
int CloseHandle(void *hObject);
int DeleteFileA(char *lpFileName);
int DeleteFileW(void *lpFileName);
int CopyFileA(char *lpExistingFileName, char *lpNewFileName, int bFailIfExists);
int MoveFileA(char *lpExistingFileName, char *lpNewFileName);
long SetFilePointer(void *hFile, long lDistanceToMove, void *lpDistanceToMoveHigh, int dwMoveMethod);
int SetEndOfFile(void *hFile);
int FlushFileBuffers(void *hFile);
int GetFileSize(void *hFile, void *lpFileSizeHigh);
int GetFileAttributesA(char *lpFileName);
int SetFileAttributesA(char *lpFileName, int dwFileAttributes);
void *FindFirstFileA(char *lpFileName, void *lpFindFileData);
int FindNextFileA(void *hFindFile, void *lpFindFileData);
int FindClose(void *hFindFile);

/* ============================================================================
 * Memory Operations
 * ============================================================================ */

/* Windows SIZE_T and HANDLE follow pointer width; use size_t/void * in shared declarations.
 * DWORD and LONG stay 32-bit; `long` is not used for handles here. */
struct MEMORY_BASIC_INFORMATION;
void *VirtualAlloc(void *lpAddress, size_t dwSize, unsigned long flAllocationType, unsigned long flProtect);
int VirtualFree(void *lpAddress, size_t dwSize, unsigned long dwFreeType);
int VirtualProtect(void *lpAddress, size_t dwSize, unsigned long flNewProtect, unsigned long *lpflOldProtect);
size_t VirtualQuery(const void *lpAddress, struct MEMORY_BASIC_INFORMATION *lpBuffer, size_t dwLength);
void *VirtualAllocEx(void *hProcess, void *lpAddress, size_t dwSize, unsigned long flAllocationType, unsigned long flProtect);
int VirtualFreeEx(void *hProcess, void *lpAddress, size_t dwSize, unsigned long dwFreeType);
int VirtualProtectEx(void *hProcess, void *lpAddress, size_t dwSize, unsigned long flNewProtect, unsigned long *lpflOldProtect);
int ReadProcessMemory(void *hProcess, const void *lpBaseAddress, void *lpBuffer, size_t nSize, size_t *lpNumberOfBytesRead);
int WriteProcessMemory(void *hProcess, void *lpBaseAddress, const void *lpBuffer, size_t nSize, size_t *lpNumberOfBytesWritten);

void *HeapCreate(int flOptions, size_t dwInitialSize, size_t dwMaximumSize);
int HeapDestroy(void *hHeap);
void *HeapAlloc(void *hHeap, int dwFlags, size_t dwBytes);
void *HeapReAlloc(void *hHeap, int dwFlags, void *lpMem, size_t dwBytes);
int HeapFree(void *hHeap, int dwFlags, void *lpMem);
size_t HeapSize(void *hHeap, int dwFlags, void *lpMem);
void *GetProcessHeap(void);

void *LocalAlloc(int uFlags, size_t uBytes);
void *LocalReAlloc(void *hMem, size_t uBytes, int uFlags);
void *LocalFree(void *hMem);
void *GlobalAlloc(int uFlags, size_t uBytes);
void *GlobalReAlloc(void *hMem, size_t uBytes, int uFlags);
void *GlobalFree(void *hMem);

/* ============================================================================
 * Process/Thread Operations
 * ============================================================================ */

int CreateProcessA(char *lpApplicationName, char *lpCommandLine, void *lpProcessAttributes, void *lpThreadAttributes, int bInheritHandles, int dwCreationFlags, void *lpEnvironment, char *lpCurrentDirectory, void *lpStartupInfo, void *lpProcessInformation);
void *OpenProcess(int dwDesiredAccess, int bInheritHandle, int dwProcessId);
int TerminateProcess(void *hProcess, int uExitCode);
int GetExitCodeProcess(void *hProcess, void *lpExitCode);
int GetCurrentProcessId(void);
void *GetCurrentProcess(void);

void *CreateThread(void *lpThreadAttributes, size_t dwStackSize, void *lpStartAddress, void *lpParameter, int dwCreationFlags, void *lpThreadId);
void *OpenThread(int dwDesiredAccess, int bInheritHandle, int dwThreadId);
int TerminateThread(void *hThread, int dwExitCode);
int SuspendThread(void *hThread);
int ResumeThread(void *hThread);
int GetThreadContext(void *hThread, void *lpContext);
int SetThreadContext(void *hThread, void *lpContext);
int GetCurrentThreadId(void);
void *GetCurrentThread(void);
void ExitThread(int dwExitCode);
void ExitProcess(int uExitCode);

/* ============================================================================
 * Synchronization
 * ============================================================================ */

int WaitForSingleObject(void *hHandle, int dwMilliseconds);
int WaitForMultipleObjects(int nCount, void *lpHandles, int bWaitAll, int dwMilliseconds);
void *CreateMutexA(void *lpMutexAttributes, int bInitialOwner, char *lpName);
int ReleaseMutex(void *hMutex);
void *CreateEventA(void *lpEventAttributes, int bManualReset, int bInitialState, char *lpName);
int SetEvent(void *hEvent);
int ResetEvent(void *hEvent);
void *CreateSemaphoreA(void *lpSemaphoreAttributes, int lInitialCount, int lMaximumCount, char *lpName);
int ReleaseSemaphore(void *hSemaphore, int lReleaseCount, void *lpPreviousCount);
void InitializeCriticalSection(void *lpCriticalSection);
void DeleteCriticalSection(void *lpCriticalSection);
void EnterCriticalSection(void *lpCriticalSection);
void LeaveCriticalSection(void *lpCriticalSection);
int TryEnterCriticalSection(void *lpCriticalSection);
void Sleep(int dwMilliseconds);

/* ============================================================================
 * Module Operations
 * ============================================================================ */

void *LoadLibraryA(char *lpLibFileName);
void *LoadLibraryW(void *lpLibFileName);
void *LoadLibraryExA(char *lpLibFileName, void *hFile, int dwFlags);
int FreeLibrary(void *hLibModule);
void *GetProcAddress(void *hModule, char *lpProcName);
void *GetModuleHandleA(char *lpModuleName);
void *GetModuleHandleW(void *lpModuleName);
int GetModuleFileNameA(void *hModule, char *lpFilename, int nSize);

/* ============================================================================
 * Registry Operations
 * ============================================================================ */

int RegOpenKeyExA(void *hKey, char *lpSubKey, int ulOptions, int samDesired, void *phkResult);
int RegCloseKey(void *hKey);
int RegQueryValueExA(void *hKey, char *lpValueName, void *lpReserved, void *lpType, void *lpData, void *lpcbData);
int RegSetValueExA(void *hKey, char *lpValueName, int Reserved, int dwType, void *lpData, int cbData);
int RegCreateKeyExA(void *hKey, char *lpSubKey, int Reserved, char *lpClass, int dwOptions, int samDesired, void *lpSecurityAttributes, void *phkResult, void *lpdwDisposition);
int RegDeleteKeyA(void *hKey, char *lpSubKey);
int RegDeleteValueA(void *hKey, char *lpValueName);
int RegEnumKeyExA(void *hKey, int dwIndex, char *lpName, void *lpcchName, void *lpReserved, char *lpClass, void *lpcchClass, void *lpftLastWriteTime);
int RegEnumValueA(void *hKey, int dwIndex, char *lpValueName, void *lpcchValueName, void *lpReserved, void *lpType, void *lpData, void *lpcbData);

/* ============================================================================
 * Security Operations
 * ============================================================================ */

int OpenProcessToken(void *ProcessHandle, int DesiredAccess, void *TokenHandle);
int OpenThreadToken(void *ThreadHandle, int DesiredAccess, int OpenAsSelf, void *TokenHandle);
int GetTokenInformation(void *TokenHandle, int TokenInformationClass, void *TokenInformation, int TokenInformationLength, void *ReturnLength);
int SetTokenInformation(void *TokenHandle, int TokenInformationClass, void *TokenInformation, int TokenInformationLength);
int AdjustTokenPrivileges(void *TokenHandle, int DisableAllPrivileges, void *NewState, int BufferLength, void *PreviousState, void *ReturnLength);
int LookupPrivilegeValueA(char *lpSystemName, char *lpName, void *lpLuid);
int ImpersonateLoggedOnUser(void *hToken);
int RevertToSelf(void);

/* ============================================================================
 * Error Handling
 * ============================================================================ */

int GetLastError(void);
void SetLastError(int dwErrCode);
int FormatMessageA(int dwFlags, void *lpSource, int dwMessageId, int dwLanguageId, char *lpBuffer, int nSize, void *Arguments);

/* ============================================================================
 * Miscellaneous
 * ============================================================================ */

void OutputDebugStringA(char *lpOutputString);
int IsDebuggerPresent(void);
void DebugBreak(void);
unsigned int GetTickCount(void);          /* DWORD: unsigned 32-bit */
unsigned long long GetTickCount64(void); /* ULONGLONG: unsigned 64-bit */
void GetSystemTime(void *lpSystemTime);
void GetLocalTime(void *lpSystemTime);
int QueryPerformanceCounter(void *lpPerformanceCount);
int QueryPerformanceFrequency(void *lpFrequency);
int GetComputerNameA(char *lpBuffer, void *nSize);
int GetUserNameA(char *lpBuffer, void *pcbBuffer);
char *GetCommandLineA(void);
char *GetEnvironmentStrings(void);
int GetEnvironmentVariableA(char *lpName, char *lpBuffer, int nSize);
int SetEnvironmentVariableA(char *lpName, char *lpValue);

/* ============================================================================
 * Cryptography (CryptoAPI / BCrypt)
 * ============================================================================ */

/* Legacy CryptoAPI (wincrypt.h) */
int CryptAcquireContextA(void *phProv, char *szContainer, char *szProvider, int dwProvType, int dwFlags);
int CryptAcquireContextW(void *phProv, void *szContainer, void *szProvider, int dwProvType, int dwFlags);
int CryptReleaseContext(void *hProv, int dwFlags);
int CryptCreateHash(void *hProv, int Algid, void *hKey, int dwFlags, void *phHash);
int CryptHashData(void *hHash, void *pbData, int dwDataLen, int dwFlags);
int CryptGetHashParam(void *hHash, int dwParam, void *pbData, void *pdwDataLen, int dwFlags);
int CryptDestroyHash(void *hHash);
int CryptDeriveKey(void *hProv, int Algid, void *hBaseData, int dwFlags, void *phKey);
int CryptGenKey(void *hProv, int Algid, int dwFlags, void *phKey);
int CryptImportKey(void *hProv, void *pbData, int dwDataLen, void *hPubKey, int dwFlags, void *phKey);
int CryptExportKey(void *hKey, void *hExpKey, int dwBlobType, int dwFlags, void *pbData, void *pdwDataLen);
int CryptEncrypt(void *hKey, void *hHash, int Final, int dwFlags, void *pbData, void *pdwDataLen, int dwBufLen);
int CryptDecrypt(void *hKey, void *hHash, int Final, int dwFlags, void *pbData, void *pdwDataLen);
int CryptDestroyKey(void *hKey);
int CryptVerifySignatureA(void *hHash, void *pbSignature, int dwSigLen, void *hPubKey, char *sDescription, int dwFlags);

/* BCrypt (Modern CNG) */
int BCryptOpenAlgorithmProvider(void *phAlgorithm, void *pszAlgId, void *pszImplementation, int dwFlags);
int BCryptCloseAlgorithmProvider(void *hAlgorithm, int dwFlags);
int BCryptCreateHash(void *hAlgorithm, void *phHash, void *pbHashObject, int cbHashObject, void *pbSecret, int cbSecret, int dwFlags);
int BCryptHashData(void *hHash, void *pbInput, int cbInput, int dwFlags);
int BCryptFinishHash(void *hHash, void *pbOutput, int cbOutput, int dwFlags);
int BCryptDestroyHash(void *hHash);
int BCryptEncrypt(void *hKey, void *pbInput, int cbInput, void *pPaddingInfo, void *pbIV, int cbIV, void *pbOutput, int cbOutput, void *pcbResult, int dwFlags);
int BCryptDecrypt(void *hKey, void *pbInput, int cbInput, void *pPaddingInfo, void *pbIV, int cbIV, void *pbOutput, int cbOutput, void *pcbResult, int dwFlags);
int BCryptGenerateSymmetricKey(void *hAlgorithm, void *phKey, void *pbKeyObject, int cbKeyObject, void *pbSecret, int cbSecret, int dwFlags);
int BCryptDestroyKey(void *hKey);

/* ============================================================================
 * Named Pipes / IPC
 * ============================================================================ */

void *CreateNamedPipeA(char *lpName, int dwOpenMode, int dwPipeMode, int nMaxInstances, int nOutBufSize, int nInBufSize, int nDefaultTimeOut, void *lpSecurityAttributes);
void *CreateNamedPipeW(void *lpName, int dwOpenMode, int dwPipeMode, int nMaxInstances, int nOutBufSize, int nInBufSize, int nDefaultTimeOut, void *lpSecurityAttributes);
int ConnectNamedPipe(void *hNamedPipe, void *lpOverlapped);
int DisconnectNamedPipe(void *hNamedPipe);
int CreatePipe(void *hReadPipe, void *hWritePipe, void *lpPipeAttributes, int nSize);
int SetNamedPipeHandleState(void *hNamedPipe, void *lpMode, void *lpMaxCollectionCount, void *lpCollectDataTimeout);
int PeekNamedPipe(void *hNamedPipe, void *lpBuffer, int nBufferSize, void *lpBytesRead, void *lpTotalBytesAvail, void *lpBytesLeftThisMessage);
int TransactNamedPipe(void *hNamedPipe, void *lpInBuffer, int nInBufferSize, void *lpOutBuffer, int nOutBufferSize, void *lpBytesRead, void *lpOverlapped);
int WaitNamedPipeA(char *lpNamedPipeName, int nTimeOut);

/* ============================================================================
 * Service Control Manager
 * ============================================================================ */

void *OpenSCManagerA(char *lpMachineName, char *lpDatabaseName, int dwDesiredAccess);
void *OpenSCManagerW(void *lpMachineName, void *lpDatabaseName, int dwDesiredAccess);
void *CreateServiceA(void *hSCManager, char *lpServiceName, char *lpDisplayName, int dwDesiredAccess, int dwServiceType, int dwStartType, int dwErrorControl, char *lpBinaryPathName, char *lpLoadOrderGroup, void *lpdwTagId, char *lpDependencies, char *lpServiceStartName, char *lpPassword);
void *CreateServiceW(void *hSCManager, void *lpServiceName, void *lpDisplayName, int dwDesiredAccess, int dwServiceType, int dwStartType, int dwErrorControl, void *lpBinaryPathName, void *lpLoadOrderGroup, void *lpdwTagId, void *lpDependencies, void *lpServiceStartName, void *lpPassword);
void *OpenServiceA(void *hSCManager, char *lpServiceName, int dwDesiredAccess);
void *OpenServiceW(void *hSCManager, void *lpServiceName, int dwDesiredAccess);
int StartServiceA(void *hService, int dwNumServiceArgs, void *lpServiceArgVectors);
int StartServiceW(void *hService, int dwNumServiceArgs, void *lpServiceArgVectors);
int ControlService(void *hService, int dwControl, void *lpServiceStatus);
int DeleteService(void *hService);
int ChangeServiceConfigA(void *hService, int dwServiceType, int dwStartType, int dwErrorControl, char *lpBinaryPathName, char *lpLoadOrderGroup, void *lpdwTagId, char *lpDependencies, char *lpServiceStartName, char *lpPassword, char *lpDisplayName);
int CloseServiceHandle(void *hSCObject);
int QueryServiceStatus(void *hService, void *lpServiceStatus);

/* ============================================================================
 * WinHTTP / WinInet (extended)
 * ============================================================================ */

void *WinHttpOpen(void *pszAgentW, int dwAccessType, void *pszProxyW, void *pszProxyBypassW, int dwFlags);
void *WinHttpConnect(void *hSession, void *pswzServerName, int nServerPort, int dwReserved);
void *WinHttpOpenRequest(void *hConnect, void *pwszVerb, void *pwszObjectName, void *pwszVersion, void *pwszReferrer, void *ppwszAcceptTypes, int dwFlags);
int WinHttpSendRequest(void *hRequest, void *pwszHeaders, int dwHeadersLength, void *lpOptional, int dwOptionalLength, int dwTotalLength, int dwContext);
int WinHttpReceiveResponse(void *hRequest, void *lpReserved);
int WinHttpReadData(void *hRequest, void *lpBuffer, int dwNumberOfBytesToRead, void *lpdwNumberOfBytesRead);
int WinHttpQueryHeaders(void *hRequest, int dwInfoLevel, void *pwszName, void *lpBuffer, void *lpdwBufferLength, void *lpdwIndex);
int WinHttpCloseHandle(void *hInternet);
void *InternetOpenA(char *lpszAgent, int dwAccessType, char *lpszProxy, char *lpszProxyBypass, int dwFlags);
void *InternetConnectA(void *hInternet, char *lpszServerName, int nServerPort, char *lpszUserName, char *lpszPassword, int dwService, int dwFlags, int dwContext);
void *HttpOpenRequestA(void *hConnect, char *lpszVerb, char *lpszObjectName, char *lpszVersion, char *lpszReferrer, void *lplpszAcceptTypes, int dwFlags, int dwContext);
int HttpSendRequestA(void *hRequest, char *lpszHeaders, int dwHeadersLength, void *lpOptional, int dwOptionalLength);

/* ============================================================================
 * Process Injection / Memory
 * ============================================================================ */

void *CreateRemoteThread(void *hProcess, void *lpThreadAttributes, int dwStackSize, void *lpStartAddress, void *lpParameter, int dwCreationFlags, void *lpThreadId);
int QueueUserAPC(void *pfnAPC, void *hThread, int dwData);
void *OpenProcess(int dwDesiredAccess, int bInheritHandle, int dwProcessId);

/* ============================================================================
 * Token / Impersonation
 * ============================================================================ */

int OpenProcessToken(void *ProcessHandle, int DesiredAccess, void *TokenHandle);
int OpenThreadToken(void *ThreadHandle, int DesiredAccess, int OpenAsSelf, void *TokenHandle);
int AdjustTokenPrivileges(void *TokenHandle, int DisableAllPrivileges, void *NewState, int BufferLength, void *PreviousState, void *ReturnLength);
int ImpersonateLoggedOnUser(void *hToken);
int RevertToSelf(void);
int DuplicateToken(void *ExistingTokenHandle, int ImpersonationLevel, void *DuplicateTokenHandle);
int DuplicateTokenEx(void *hExistingToken, int dwDesiredAccess, void *lpTokenAttributes, int ImpersonationLevel, int TokenType, void *phNewToken);
int LogonUserA(char *lpszUsername, char *lpszDomain, char *lpszPassword, int dwLogonType, int dwLogonProvider, void *phToken);
int LogonUserW(void *lpszUsername, void *lpszDomain, void *lpszPassword, int dwLogonType, int dwLogonProvider, void *phToken);
