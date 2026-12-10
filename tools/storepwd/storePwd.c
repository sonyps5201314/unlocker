// SPDX-License-Identifier: MIT
// 32 位通用版 storePwd.exe（兼容 Windows 2000 ~ Windows 11 全部 32/64 位系统）

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ntsecapi.h>

#ifndef POLICY_CREATE_SECRET
#define POLICY_CREATE_SECRET 0x00000020L
#endif

#ifndef POLICY_VIEW_LOCAL_INFORMATION
#define POLICY_VIEW_LOCAL_INFORMATION 0x00000001L
#endif

#ifndef DOMAIN_USER_RID_ADMIN
#define DOMAIN_USER_RID_ADMIN 0x000001F4L
#endif

#ifndef SECURITY_MAX_SID_SIZE
#define SECURITY_MAX_SID_SIZE 68
#endif

#ifndef LM20_UNLEN
#define LM20_UNLEN 20
#endif

#ifndef KEY_WOW64_64KEY
#define KEY_WOW64_64KEY 0x0100
#endif

#ifndef BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE
#define BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE 0x00000001
#endif

#ifndef BASE_SEARCH_PATH_PERMANENT
#define BASE_SEARCH_PATH_PERMANENT 0x00008000
#endif

#ifndef LOAD_LIBRARY_SEARCH_APPLICATION_DIR
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR 0x00000200
#endif

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

typedef BOOL (WINAPI *PFN_SetSearchPathMode)(DWORD Flags);
typedef BOOL (WINAPI *PFN_SetDefaultDllDirectories)(DWORD DirectoryFlags);
typedef BOOL (WINAPI *PFN_SetDllDirectoryW)(LPCWSTR lpPathName);
typedef BOOL (WINAPI *PFN_IsWow64Process)(HANDLE hProcess, PBOOL Wow64Process);
typedef DWORD (WINAPI *PFN_NetUserSetInfo)(
    LPCWSTR servername,
    LPCWSTR username,
    DWORD level,
    LPBYTE buf,
    LPDWORD parm_err
);
typedef DWORD (WINAPI *PFN_GetFileVersionInfoSizeW)(LPCWSTR lptstrFilename, LPDWORD lpdwHandle);
typedef BOOL (WINAPI *PFN_GetFileVersionInfoW)(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData);
typedef BOOL (WINAPI *PFN_VerQueryValueW)(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID *lplpBuffer, PUINT puLen);

#define IFEO_SETUP_SUBKEY L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\setup.exe"

typedef struct _MY_USER_INFO_0 {
    LPWSTR usri0_name;
} MY_USER_INFO_0;

static WCHAR g_logPath[MAX_PATH + 32];
static WCHAR g_logBuf[1024];
static BOOL g_logStarted = FALSE;

static void zeroMem(void *dst, SIZE_T size) {
    volatile unsigned char *p = (volatile unsigned char *)dst;
    while (size--) {
        *p++ = 0;
    }
}

static void writeStderrA(const char *msg) {
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    DWORD written = 0;
    DWORD len = 0;
    if (hErr == NULL || hErr == INVALID_HANDLE_VALUE) {
        return;
    }
    while (msg[len] != '\0') {
        len++;
    }
    WriteFile(hErr, msg, len, &written, NULL);
}

static void appendWideChar(WCHAR *buf, SIZE_T cap, SIZE_T *pos, WCHAR ch) {
    if (*pos + 1 < cap) {
        buf[(*pos)++] = ch;
        buf[*pos] = L'\0';
    }
}

static void appendWideStr(WCHAR *buf, SIZE_T cap, SIZE_T *pos, LPCWSTR s) {
    while (*s != L'\0') {
        appendWideChar(buf, cap, pos, *s++);
    }
}

static void appendUInt(WCHAR *buf, SIZE_T cap, SIZE_T *pos, ULONG val, int width, WCHAR pad) {
    WCHAR tmp[16];
    int n = 0;
    if (val == 0) {
        tmp[n++] = L'0';
    } else {
        while (val > 0 && n < 15) {
            tmp[n++] = (WCHAR)(L'0' + (val % 10));
            val /= 10;
        }
    }
    while (n < width) {
        appendWideChar(buf, cap, pos, pad);
        width--;
    }
    while (n > 0) {
        appendWideChar(buf, cap, pos, tmp[--n]);
    }
}

static void appendInt(WCHAR *buf, SIZE_T cap, SIZE_T *pos, LONG val) {
    ULONG uval;
    if (val < 0) {
        appendWideChar(buf, cap, pos, L'-');
        uval = (ULONG)(-(val + 1)) + 1U;
    } else {
        uval = (ULONG)val;
    }
    appendUInt(buf, cap, pos, uval, 0, L' ');
}

static void writeLogRaw(LPCWSTR line) {
    HANDLE hFile;
    SIZE_T pos = 0;
    DWORD written = 0;

    if (g_logPath[0] == L'\0') {
        return;
    }

    hFile = CreateFileW(
        g_logPath,
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        return;
    }

    g_logBuf[0] = L'\0';
    appendWideStr(g_logBuf, 1024, &pos, line);
    appendWideStr(g_logBuf, 1024, &pos, L"\r\n");

    SetFilePointer(hFile, 0, NULL, FILE_END);
    WriteFile(hFile, g_logBuf, (DWORD)(pos * sizeof(WCHAR)), &written, NULL);
    CloseHandle(hFile);
}

static void logMessageWithULong(LPCWSTR prefix, ULONG val) {
    WCHAR line[256];
    SIZE_T pos = 0;
    line[0] = L'\0';
    appendWideStr(line, 256, &pos, prefix);
    appendUInt(line, 256, &pos, val, 0, L' ');
    writeLogRaw(line);
}

static void logMessageWithLong(LPCWSTR prefix, LONG val) {
    WCHAR line[256];
    SIZE_T pos = 0;
    line[0] = L'\0';
    appendWideStr(line, 256, &pos, prefix);
    appendInt(line, 256, &pos, val);
    writeLogRaw(line);
}

static void logStartBanner(void) {
    SYSTEMTIME st;
    WCHAR line[128];
    SIZE_T pos = 0;

    GetLocalTime(&st);
    line[0] = L'\0';
    appendWideStr(line, 128, &pos, L"***** Log started: ");
    appendUInt(line, 128, &pos, st.wYear, 4, L'0');
    appendWideChar(line, 128, &pos, L'-');
    appendUInt(line, 128, &pos, st.wMonth, 2, L'0');
    appendWideChar(line, 128, &pos, L'-');
    appendUInt(line, 128, &pos, st.wDay, 2, L'0');
    appendWideChar(line, 128, &pos, L' ');
    appendUInt(line, 128, &pos, st.wHour, 2, L'0');
    appendWideChar(line, 128, &pos, L':');
    appendUInt(line, 128, &pos, st.wMinute, 2, L'0');
    appendWideChar(line, 128, &pos, L':');
    appendUInt(line, 128, &pos, st.wSecond, 2, L'0');
    writeLogRaw(line);
}

static void logOsVersion(DWORD major, DWORD minor, int bits) {
    WCHAR line[128];
    SIZE_T pos = 0;
    line[0] = L'\0';
    appendWideStr(line, 128, &pos, L"OS version: ");
    appendUInt(line, 128, &pos, major, 0, L' ');
    appendWideChar(line, 128, &pos, L'.');
    appendUInt(line, 128, &pos, minor, 0, L' ');
    appendWideStr(line, 128, &pos, L", ");
    appendInt(line, 128, &pos, bits);
    appendWideStr(line, 128, &pos, L"-bit");
    writeLogRaw(line);
}

static BOOL isRunningUnderWow64(void) {
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32");
    PFN_IsWow64Process fnIsWow64;
    BOOL wow64 = FALSE;

    if (hKernel32 == NULL) {
        return FALSE;
    }
    fnIsWow64 = (PFN_IsWow64Process)GetProcAddress(hKernel32, "IsWow64Process");
    if (fnIsWow64 == NULL) {
        return FALSE;
    }
    if (!fnIsWow64(GetCurrentProcess(), &wow64)) {
        return FALSE;
    }
    return wow64;
}

// 复刻原版 WinUtil_EnableSafePathSearching，但对 Win2000 缺失的 API 动态探测以防加载失败
static BOOL enableSafePathSearching(BOOL clearPath) {
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32");
    PFN_SetSearchPathMode fnSetSearchPathMode;
    PFN_SetDefaultDllDirectories fnSetDefaultDllDirs;
    PFN_SetDllDirectoryW fnSetDllDirectoryW;

    if (clearPath) {
        if (!SetEnvironmentVariableW(L"PATH", NULL)) {
            writeStderrA("Panic:  WinUtil_EnableSafePathSearching: SetEnvironmentVariableW of PATH failed\n");
            return FALSE;
        }
    }

    if (hKernel32 != NULL) {
        fnSetSearchPathMode = (PFN_SetSearchPathMode)GetProcAddress(hKernel32, "SetSearchPathMode");
        if (fnSetSearchPathMode != NULL) {
            if (!fnSetSearchPathMode(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT)) {
                writeStderrA("Panic:  WinUtil_EnableSafePathSearching: SetSearchPathMode failed\n");
                return FALSE;
            }
        }

        fnSetDefaultDllDirs = (PFN_SetDefaultDllDirectories)GetProcAddress(hKernel32, "SetDefaultDllDirectories");
        if (fnSetDefaultDllDirs != NULL) {
            if (!fnSetDefaultDllDirs(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)) {
                writeStderrA("Panic:  WinUtil_EnableSafePathSearching: SetDefaultDllDirectories failed\n");
                return FALSE;
            }
        } else {
            fnSetDllDirectoryW = (PFN_SetDllDirectoryW)GetProcAddress(hKernel32, "SetDllDirectoryW");
            if (fnSetDllDirectoryW != NULL) {
                if (!fnSetDllDirectoryW(L"")) {
                    writeStderrA("Panic:  WinUtil_EnableSafePathSearching: SetDllDirectoryW failed\n");
                    return FALSE;
                }
            }
        }
    }

    return TRUE;
}

#define STOREPWD_MODE_NONE             0
#define STOREPWD_MODE_INSTALL          1
#define STOREPWD_MODE_RENAME_ONLY      2
#define STOREPWD_MODE_UPGRADER_WRAPPER 3
#define STOREPWD_MODE_SETUP_WRAPPER    4

static int parseModeAndRest(LPCWSTR *outRest) {
    LPCWSTR p = GetCommandLineW();
    WCHAR arg1[16];
    SIZE_T idx = 0;
    BOOL inQuotes = FALSE;

    if (outRest != NULL) {
        *outRest = L"";
    }

    if (p == NULL) {
        return STOREPWD_MODE_NONE;
    }

    while (*p == L' ' || *p == L'\t') {
        p++;
    }

    if (*p == L'"') {
        p++;
        while (*p != L'\0' && *p != L'"') {
            p++;
        }
        if (*p == L'"') {
            p++;
        }
    } else {
        while (*p != L'\0' && *p != L' ' && *p != L'\t') {
            p++;
        }
    }

    while (*p == L' ' || *p == L'\t') {
        p++;
    }
    if (*p == L'\0') {
        return STOREPWD_MODE_NONE;
    }

    while (*p != L'\0') {
        if (*p == L'"') {
            inQuotes = !inQuotes;
            p++;
            continue;
        }
        if (!inQuotes && (*p == L' ' || *p == L'\t')) {
            break;
        }
        if (idx + 1 >= sizeof(arg1) / sizeof(arg1[0])) {
            return STOREPWD_MODE_NONE;
        }
        arg1[idx++] = *p++;
    }
    arg1[idx] = L'\0';

    while (*p == L' ' || *p == L'\t') {
        p++;
    }
    if (outRest != NULL) {
        *outRest = p;
    }

    if (lstrcmpiW(arg1, L"-i") == 0) {
        return STOREPWD_MODE_INSTALL;
    }
    if (lstrcmpiW(arg1, L"-r") == 0) {
        return STOREPWD_MODE_RENAME_ONLY;
    }
    if (lstrcmpiW(arg1, L"-u") == 0) {
        return STOREPWD_MODE_UPGRADER_WRAPPER;
    }
    if (lstrcmpiW(arg1, L"-w") == 0) {
        return STOREPWD_MODE_SETUP_WRAPPER;
    }
    return STOREPWD_MODE_NONE;
}

static BOOL buildSiblingPath(WCHAR *outPath, SIZE_T cap, LPCWSTR fileName) {
    DWORD len = GetModuleFileNameW(NULL, outPath, (DWORD)cap);
    DWORD i;
    SIZE_T pos;

    if (len == 0 || len >= cap) {
        return FALSE;
    }

    i = len;
    while (i > 0 && outPath[i - 1] != L'\\' && outPath[i - 1] != L'/') {
        i--;
    }
    outPath[i] = L'\0';
    pos = i;
    appendWideStr(outPath, cap, &pos, fileName);
    return TRUE;
}

static void initLogPath(void) {
    DWORD len = GetTempPathW(MAX_PATH, g_logPath);
    SIZE_T pos;

    if (len == 0 || len >= MAX_PATH) {
        g_logPath[0] = L'\0';
        return;
    }
    pos = len;
    if (g_logPath[pos - 1] != L'\\' && g_logPath[pos - 1] != L'/') {
        appendWideChar(g_logPath, MAX_PATH + 32, &pos, L'\\');
    }
    appendWideStr(g_logPath, MAX_PATH + 32, &pos, L"StorePwdLog.txt");
}

static BOOL isVersionAtLeast(DWORD major, DWORD minor) {
    OSVERSIONINFOEXW osvi;
    ULONGLONG condMask = 0;

    zeroMem(&osvi, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    osvi.dwMajorVersion = major;
    osvi.dwMinorVersion = minor;

    condMask = VerSetConditionMask(condMask, VER_MAJORVERSION, VER_GREATER_EQUAL);
    condMask = VerSetConditionMask(condMask, VER_MINORVERSION, VER_GREATER_EQUAL);
    condMask = VerSetConditionMask(condMask, VER_BUILDNUMBER, VER_GREATER_EQUAL);
    condMask = VerSetConditionMask(condMask, VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL);
    condMask = VerSetConditionMask(condMask, VER_SERVICEPACKMINOR, VER_GREATER_EQUAL);

    return VerifyVersionInfoW(
        &osvi,
        VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER | VER_SERVICEPACKMAJOR | VER_SERVICEPACKMINOR,
        condMask
    ) != 0;
}

static ULONG setAutologonPassword(LPCWSTR password) {
    LSA_OBJECT_ATTRIBUTES objAttr;
    LSA_HANDLE policyHandle = NULL;
    LSA_UNICODE_STRING keyName;
    LSA_UNICODE_STRING privateData;
    NTSTATUS status;
    ULONG winErr;
    DWORD pwdChars;

    zeroMem(&objAttr, sizeof(objAttr));
    status = LsaOpenPolicy(NULL, &objAttr, POLICY_CREATE_SECRET, &policyHandle);
    if (status != 0) {
        winErr = LsaNtStatusToWinError(status);
        logMessageWithULong(L"Failed call to LsaOpenPolicy, error: ", winErr);
        return winErr;
    }

    keyName.Buffer = (PWSTR)L"DefaultPassword";
    keyName.Length = 15 * sizeof(WCHAR);
    keyName.MaximumLength = 16 * sizeof(WCHAR);

    pwdChars = (DWORD)lstrlenW(password);
    privateData.Buffer = (PWSTR)password;
    privateData.Length = (USHORT)(pwdChars * sizeof(WCHAR));
    privateData.MaximumLength = (USHORT)((pwdChars + 1) * sizeof(WCHAR));

    writeLogRaw(L"Setting the secret");
    status = LsaStorePrivateData(policyHandle, &keyName, &privateData);
    winErr = LsaNtStatusToWinError(status);
    LsaClose(policyHandle);

    if (winErr != 0) {
        logMessageWithULong(L"LsaStorePrivateData failed, error: ", winErr);
    }
    return winErr;
}

static void ensureLogStarted(BOOL wow64) {
    OSVERSIONINFOW osvi;

    if (g_logStarted) {
        return;
    }
    g_logStarted = TRUE;

    initLogPath();
    logStartBanner();

    zeroMem(&osvi, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
#pragma warning(push)
#pragma warning(disable: 4996)
    if (GetVersionExW(&osvi)) {
        logOsVersion(osvi.dwMajorVersion, osvi.dwMinorVersion, wow64 ? 64 : 32);
    }
#pragma warning(pop)
}

static void trimWhitespaceW(WCHAR *s) {
    SIZE_T start = 0;
    SIZE_T len = (SIZE_T)lstrlenW(s);
    SIZE_T i;

    while (start < len && (s[start] == L' ' || s[start] == L'\t' || s[start] == L'\r' || s[start] == L'\n')) {
        start++;
    }
    while (len > start && (s[len - 1] == L' ' || s[len - 1] == L'\t' || s[len - 1] == L'\r' || s[len - 1] == L'\n')) {
        len--;
    }
    if (start > 0) {
        for (i = 0; i < len - start; i++) {
            s[i] = s[start + i];
        }
    }
    s[len - start] = L'\0';
}

// 按 Windows SAM 账户名规则校验目标名称合法性，避免传入无效字符或超长名称导致重命名失败
static BOOL isValidSamUserName(LPCWSTR name) {
    DWORD len = (DWORD)lstrlenW(name);
    DWORD i;
    BOOL hasNonDotSpace = FALSE;

    if (len == 0 || len > LM20_UNLEN) {
        return FALSE;
    }
    if (name[len - 1] == L'.') {
        return FALSE;
    }
    for (i = 0; i < len; i++) {
        WCHAR ch = name[i];
        if (ch < 0x20) {
            return FALSE;
        }
        switch (ch) {
        case L'"':
        case L'/':
        case L'\\':
        case L'[':
        case L']':
        case L':':
        case L';':
        case L'|':
        case L'=':
        case L',':
        case L'+':
        case L'*':
        case L'?':
        case L'<':
        case L'>':
        case L'@':
            return FALSE;
        default:
            break;
        }
        if (ch != L'.' && ch != L' ') {
            hasNonDotSpace = TRUE;
        }
    }
    return hasNonDotSpace;
}

// 通过本机 Account Domain SID + RID 500 定位内置管理员当前账户名（兼容任意系统语言）
static BOOL getBuiltInAdminName(WCHAR *outName, DWORD cap) {
    LSA_OBJECT_ATTRIBUTES objAttr;
    LSA_HANDLE policyHandle = NULL;
    PPOLICY_ACCOUNT_DOMAIN_INFO domInfo = NULL;
    NTSTATUS status;
    UCHAR subCount;
    UCHAR i;
    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    PSID adminSid = (PSID)sidBuf;
    WCHAR domName[256];
    DWORD nameLen = cap;
    DWORD domLen = 256;
    SID_NAME_USE sidUse = SidTypeUnknown;
    BOOL ok;

    zeroMem(&objAttr, sizeof(objAttr));
    status = LsaOpenPolicy(NULL, &objAttr, POLICY_VIEW_LOCAL_INFORMATION, &policyHandle);
    if (status != 0) {
        logMessageWithULong(L"LsaOpenPolicy(VIEW_LOCAL_INFORMATION) failed, error: ", LsaNtStatusToWinError(status));
        return FALSE;
    }

    status = LsaQueryInformationPolicy(policyHandle, PolicyAccountDomainInformation, (PVOID *)&domInfo);
    LsaClose(policyHandle);
    if (status != 0 || domInfo == NULL || domInfo->DomainSid == NULL || !IsValidSid(domInfo->DomainSid)) {
        if (domInfo != NULL) {
            LsaFreeMemory(domInfo);
        }
        logMessageWithULong(L"LsaQueryInformationPolicy(AccountDomain) failed, error: ", LsaNtStatusToWinError(status));
        return FALSE;
    }

    subCount = *GetSidSubAuthorityCount(domInfo->DomainSid);
    if (subCount >= SID_MAX_SUB_AUTHORITIES) {
        LsaFreeMemory(domInfo);
        return FALSE;
    }

    zeroMem(sidBuf, sizeof(sidBuf));
    if (!InitializeSid(adminSid, GetSidIdentifierAuthority(domInfo->DomainSid), (BYTE)(subCount + 1))) {
        LsaFreeMemory(domInfo);
        return FALSE;
    }
    for (i = 0; i < subCount; i++) {
        *GetSidSubAuthority(adminSid, i) = *GetSidSubAuthority(domInfo->DomainSid, i);
    }
    *GetSidSubAuthority(adminSid, subCount) = DOMAIN_USER_RID_ADMIN;
    LsaFreeMemory(domInfo);

    zeroMem(domName, sizeof(domName));
    ok = LookupAccountSidW(NULL, adminSid, outName, &nameLen, domName, &domLen, &sidUse);
    if (!ok || sidUse != SidTypeUser) {
        logMessageWithULong(L"LookupAccountSidW(RID 500) failed, error: ", GetLastError());
        return FALSE;
    }
    return TRUE;
}

static BOOL findEasyInstallWinntSif(WCHAR *outPath, SIZE_T cap, BOOL allowSystemWinntInf) {
    static const LPCWSTR candidates[2] = { L"A:\\winnt.sif", L"B:\\winnt.sif" };
    UINT prevErrMode;
    int i;
    BOOL found = FALSE;

    // 屏蔽空软驱的“驱动器中没有磁盘”系统模态弹窗
    prevErrMode = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    for (i = 0; i < 2; i++) {
        DWORD attrs = GetFileAttributesW(candidates[i]);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            SIZE_T pos = 0;
            outPath[0] = L'\0';
            appendWideStr(outPath, cap, &pos, candidates[i]);
            found = TRUE;
            break;
        }
    }
    SetErrorMode(prevErrMode);

    if (!found && allowSystemWinntInf) {
        WCHAR sysInf[MAX_PATH + 32];
        DWORD sysLen;
        DWORD attrs;

        zeroMem(sysInf, sizeof(sysInf));
        sysLen = GetSystemDirectoryW(sysInf, MAX_PATH);
        if (sysLen > 0 && sysLen < MAX_PATH) {
            SIZE_T pos = sysLen;
            if (sysInf[pos - 1] != L'\\' && sysInf[pos - 1] != L'/') {
                appendWideChar(sysInf, MAX_PATH + 32, &pos, L'\\');
            }
            appendWideStr(sysInf, MAX_PATH + 32, &pos, L"$winnt$.inf");
            attrs = GetFileAttributesW(sysInf);
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                SIZE_T outPos = 0;
                outPath[0] = L'\0';
                appendWideStr(outPath, cap, &outPos, sysInf);
                found = TRUE;
            }
        }
    }
    return found;
}

static BOOL renameAccountViaNetApi(LPCWSTR oldName, LPCWSTR newName) {
    WCHAR dllPath[MAX_PATH + 32];
    DWORD sysLen;
    SIZE_T pos;
    HMODULE hNetApi;
    PFN_NetUserSetInfo fnNetUserSetInfo;
    MY_USER_INFO_0 ui0;
    DWORD nerr;

    zeroMem(dllPath, sizeof(dllPath));
    sysLen = GetSystemDirectoryW(dllPath, MAX_PATH);
    if (sysLen == 0 || sysLen >= MAX_PATH) {
        logMessageWithULong(L"GetSystemDirectoryW failed, error: ", GetLastError());
        return FALSE;
    }
    pos = sysLen;
    if (dllPath[pos - 1] != L'\\' && dllPath[pos - 1] != L'/') {
        appendWideChar(dllPath, MAX_PATH + 32, &pos, L'\\');
    }
    appendWideStr(dllPath, MAX_PATH + 32, &pos, L"netapi32.dll");

    hNetApi = LoadLibraryW(dllPath);
    if (hNetApi == NULL) {
        logMessageWithULong(L"LoadLibraryW(netapi32.dll) failed, error: ", GetLastError());
        return FALSE;
    }

    fnNetUserSetInfo = (PFN_NetUserSetInfo)GetProcAddress(hNetApi, "NetUserSetInfo");
    if (fnNetUserSetInfo == NULL) {
        logMessageWithULong(L"GetProcAddress(NetUserSetInfo) failed, error: ", GetLastError());
        FreeLibrary(hNetApi);
        return FALSE;
    }

    ui0.usri0_name = (LPWSTR)newName;
    nerr = fnNetUserSetInfo(NULL, oldName, 0, (LPBYTE)&ui0, NULL);
    FreeLibrary(hNetApi);

    if (nerr != 0) {
        logMessageWithULong(L"NetUserSetInfo(rename admin) failed, error: ", nerr);
        return FALSE;
    }
    return TRUE;
}

static void syncWinlogonUserName(BOOL wow64, LPCWSTR oldName, LPCWSTR newName) {
    REGSAM samDesired = KEY_QUERY_VALUE | KEY_SET_VALUE;
    HKEY hKey = NULL;
    LONG regErr;
    DWORD cbNew;
    WCHAR altBuf[256];
    DWORD altType = 0;
    DWORD cbAlt = sizeof(altBuf) - sizeof(WCHAR);

    if (wow64) {
        samDesired |= KEY_WOW64_64KEY;
    }

    regErr = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        0,
        samDesired,
        &hKey
    );
    if (regErr != ERROR_SUCCESS) {
        logMessageWithLong(L"Warning: couldn't open Winlogon key to sync DefaultUserName, error: ", regErr);
        return;
    }

    cbNew = (DWORD)((lstrlenW(newName) + 1) * sizeof(WCHAR));
    regErr = RegSetValueExW(hKey, L"DefaultUserName", 0, REG_SZ, (const BYTE *)newName, cbNew);
    if (regErr != ERROR_SUCCESS) {
        logMessageWithLong(L"Warning: RegSetValueEx(DefaultUserName) failed, error: ", regErr);
    }

    zeroMem(altBuf, sizeof(altBuf));
    if (RegQueryValueExW(hKey, L"AltDefaultUserName", NULL, &altType, (LPBYTE)altBuf, &cbAlt) == ERROR_SUCCESS &&
        altType == REG_SZ &&
        lstrcmpiW(altBuf, oldName) == 0) {
        regErr = RegSetValueExW(hKey, L"AltDefaultUserName", 0, REG_SZ, (const BYTE *)newName, cbNew);
        if (regErr != ERROR_SUCCESS) {
            logMessageWithLong(L"Warning: RegSetValueEx(AltDefaultUserName) failed, error: ", regErr);
        }
    }

    RegCloseKey(hKey);
}

// Pre-Vista 简易安装的 winnt.sif 仅把向导用户名写入 [UserData] FullName，这里将内置管理员重命名为该名称
static BOOL renameBuiltInAdminFromSif(BOOL wow64, BOOL allowSystemWinntInf) {
    WCHAR sifPath[MAX_PATH + 32];
    WCHAR targetName[128];
    WCHAR currentAdmin[256];
    WCHAR compName[MAX_COMPUTERNAME_LENGTH + 16];
    DWORD compLen = MAX_COMPUTERNAME_LENGTH + 16;

    zeroMem(sifPath, sizeof(sifPath));
    if (!findEasyInstallWinntSif(sifPath, MAX_PATH + 32, allowSystemWinntInf)) {
        return FALSE;
    }

    zeroMem(targetName, sizeof(targetName));
    GetPrivateProfileStringW(L"UserData", L"FullName", L"", targetName, 128, sifPath);
    trimWhitespaceW(targetName);
    if (targetName[0] == L'\0') {
        return FALSE;
    }

    ensureLogStarted(wow64);

    if (!isValidSamUserName(targetName)) {
        writeLogRaw(L"Skipping admin rename: winnt.sif FullName is not a valid local account name");
        return FALSE;
    }

    zeroMem(compName, sizeof(compName));
    if (GetComputerNameW(compName, &compLen) && lstrcmpiW(targetName, compName) == 0) {
        writeLogRaw(L"Skipping admin rename: target name matches computer name");
        return FALSE;
    }

    zeroMem(currentAdmin, sizeof(currentAdmin));
    if (!getBuiltInAdminName(currentAdmin, 256)) {
        return FALSE;
    }

    if (lstrcmpiW(currentAdmin, targetName) == 0) {
        writeLogRaw(L"Built-in administrator already matches target name");
        return TRUE;
    }

    writeLogRaw(L"Renaming built-in administrator account from winnt.sif FullName");
    if (!renameAccountViaNetApi(currentAdmin, targetName)) {
        return FALSE;
    }

    writeLogRaw(L"Built-in administrator renamed, syncing Winlogon DefaultUserName");
    syncWinlogonUserName(wow64, currentAdmin, targetName);
    return TRUE;
}

static BOOL buildSystemFilePath(WCHAR *outPath, SIZE_T cap, LPCWSTR fileName) {
    DWORD sysLen;
    SIZE_T pos;

    zeroMem(outPath, cap * sizeof(WCHAR));
    sysLen = GetSystemDirectoryW(outPath, (UINT)cap);
    if (sysLen == 0 || sysLen >= cap) {
        return FALSE;
    }
    pos = sysLen;
    if (outPath[pos - 1] != L'\\' && outPath[pos - 1] != L'/') {
        appendWideChar(outPath, cap, &pos, L'\\');
    }
    appendWideStr(outPath, cap, &pos, fileName);
    return TRUE;
}

static BOOL queryMsiVersion(WORD *outMajor, WORD *outMinor, WORD *outBuild, WORD *outRev) {
    WCHAR msiPath[MAX_PATH + 32];
    WCHAR verDllPath[MAX_PATH + 32];
    HMODULE hVerDll = NULL;
    PFN_GetFileVersionInfoSizeW fnGetSize;
    PFN_GetFileVersionInfoW fnGetInfo;
    PFN_VerQueryValueW fnVerQuery;
    DWORD dummy = 0;
    DWORD infoSize;
    LPVOID buf = NULL;
    VS_FIXEDFILEINFO *ffi = NULL;
    UINT ffiLen = 0;
    BOOL ok = FALSE;

    if (!buildSystemFilePath(msiPath, MAX_PATH + 32, L"msi.dll") ||
        !buildSystemFilePath(verDllPath, MAX_PATH + 32, L"version.dll")) {
        return FALSE;
    }

    hVerDll = LoadLibraryW(verDllPath);
    if (hVerDll == NULL) {
        return FALSE;
    }

    fnGetSize = (PFN_GetFileVersionInfoSizeW)GetProcAddress(hVerDll, "GetFileVersionInfoSizeW");
    fnGetInfo = (PFN_GetFileVersionInfoW)GetProcAddress(hVerDll, "GetFileVersionInfoW");
    fnVerQuery = (PFN_VerQueryValueW)GetProcAddress(hVerDll, "VerQueryValueW");
    if (fnGetSize != NULL && fnGetInfo != NULL && fnVerQuery != NULL) {
        infoSize = fnGetSize(msiPath, &dummy);
        if (infoSize > 0) {
            buf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, infoSize);
            if (buf != NULL) {
                if (fnGetInfo(msiPath, 0, infoSize, buf) &&
                    fnVerQuery(buf, L"\\", (LPVOID *)&ffi, &ffiLen) &&
                    ffi != NULL &&
                    ffiLen >= sizeof(VS_FIXEDFILEINFO)) {
                    *outMajor = HIWORD(ffi->dwFileVersionMS);
                    *outMinor = LOWORD(ffi->dwFileVersionMS);
                    *outBuild = HIWORD(ffi->dwFileVersionLS);
                    *outRev = LOWORD(ffi->dwFileVersionLS);
                    ok = TRUE;
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
    }

    FreeLibrary(hVerDll);
    return ok;
}

static BOOL isMsiVersionBelow31(void) {
    WORD major = 0, minor = 0, build = 0, rev = 0;
    if (!queryMsiVersion(&major, &minor, &build, &rev)) {
        return TRUE;
    }
    return (major < 3) || (major == 3 && minor < 1);
}

static void logMsiVersion(LPCWSTR prefix) {
    WORD major = 0, minor = 0, build = 0, rev = 0;
    WCHAR line[256];
    SIZE_T pos = 0;

    line[0] = L'\0';
    appendWideStr(line, 256, &pos, prefix);
    if (queryMsiVersion(&major, &minor, &build, &rev)) {
        appendUInt(line, 256, &pos, major, 0, L' ');
        appendWideChar(line, 256, &pos, L'.');
        appendUInt(line, 256, &pos, minor, 0, L' ');
        appendWideChar(line, 256, &pos, L'.');
        appendUInt(line, 256, &pos, build, 0, L' ');
        appendWideChar(line, 256, &pos, L'.');
        appendUInt(line, 256, &pos, rev, 0, L' ');
    } else {
        appendWideStr(line, 256, &pos, L"unavailable");
    }
    writeLogRaw(line);
}

static BOOL buildSelfDebuggerCmd(WCHAR *outBuf, SIZE_T cap) {
    WCHAR selfPath[MAX_PATH + 32];
    WCHAR shortPath[MAX_PATH + 32];
    LPCWSTR usePath;
    DWORD len;
    DWORD shortLen;
    SIZE_T pos = 0;

    zeroMem(selfPath, sizeof(selfPath));
    zeroMem(shortPath, sizeof(shortPath));
    len = GetModuleFileNameW(NULL, selfPath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return FALSE;
    }

    usePath = selfPath;
    shortLen = GetShortPathNameW(selfPath, shortPath, MAX_PATH);
    if (shortLen > 0 && shortLen < MAX_PATH) {
        usePath = shortPath;
    }

    // CreateProcessInternalW 的 ImageFileDebuggerCommand 缓冲区为 MAX_PATH
    if ((SIZE_T)lstrlenW(usePath) + 6 >= MAX_PATH || (SIZE_T)lstrlenW(usePath) + 6 >= cap) {
        return FALSE;
    }

    outBuf[0] = L'\0';
    appendWideChar(outBuf, cap, &pos, L'"');
    appendWideStr(outBuf, cap, &pos, usePath);
    appendWideStr(outBuf, cap, &pos, L"\" -w");
    return TRUE;
}

static BOOL installSetupIfeo(LPCWSTR debuggerCmd) {
    HKEY hKey = NULL;
    DWORD disp = 0;
    LONG regErr;
    WCHAR existing[MAX_PATH + 32];
    DWORD valType = 0;
    DWORD cbExisting = sizeof(existing) - sizeof(WCHAR);
    DWORD cbCmd;

    regErr = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        IFEO_SETUP_SUBKEY,
        0,
        NULL,
        0,
        KEY_QUERY_VALUE | KEY_SET_VALUE,
        NULL,
        &hKey,
        &disp
    );
    if (regErr != ERROR_SUCCESS) {
        logMessageWithLong(L"Failed to create/open IFEO setup.exe key, error: ", regErr);
        return FALSE;
    }

    zeroMem(existing, sizeof(existing));
    if (RegQueryValueExW(hKey, L"Debugger", NULL, &valType, (LPBYTE)existing, &cbExisting) == ERROR_SUCCESS &&
        existing[0] != L'\0' &&
        lstrcmpiW(existing, debuggerCmd) != 0) {
        writeLogRaw(L"Existing IFEO Debugger for setup.exe belongs to another program, skipping");
        RegCloseKey(hKey);
        return FALSE;
    }

    cbCmd = (DWORD)((lstrlenW(debuggerCmd) + 1) * sizeof(WCHAR));
    regErr = RegSetValueExW(hKey, L"Debugger", 0, REG_SZ, (const BYTE *)debuggerCmd, cbCmd);
    RegCloseKey(hKey);
    if (regErr != ERROR_SUCCESS) {
        logMessageWithLong(L"Failed to set IFEO Debugger value, error: ", regErr);
        return FALSE;
    }
    return TRUE;
}

static void cleanupSetupIfeoIfOwned(LPCWSTR expectedDebugger) {
    HKEY hKey = NULL;
    LONG regErr;
    WCHAR existing[MAX_PATH + 32];
    DWORD valType = 0;
    DWORD cbExisting = sizeof(existing) - sizeof(WCHAR);
    DWORD subKeys = 0;
    DWORD values = 0;

    regErr = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        IFEO_SETUP_SUBKEY,
        0,
        KEY_QUERY_VALUE | KEY_SET_VALUE,
        &hKey
    );
    if (regErr != ERROR_SUCCESS) {
        return;
    }

    zeroMem(existing, sizeof(existing));
    if (RegQueryValueExW(hKey, L"Debugger", NULL, &valType, (LPBYTE)existing, &cbExisting) == ERROR_SUCCESS &&
        valType == REG_SZ &&
        lstrcmpiW(existing, expectedDebugger) == 0) {
        RegDeleteValueW(hKey, L"Debugger");
    }

    if (RegQueryInfoKeyW(hKey, NULL, NULL, NULL, &subKeys, NULL, NULL, &values, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        if (subKeys == 0 && values == 0) {
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, IFEO_SETUP_SUBKEY);
        }
        return;
    }

    RegCloseKey(hKey);
}

static BOOL isServiceInstalled(LPCWSTR serviceName) {
    SC_HANDLE hScm;
    SC_HANDLE hSvc;

    hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hScm == NULL) {
        return FALSE;
    }
    hSvc = OpenServiceW(hScm, serviceName, SERVICE_QUERY_STATUS);
    if (hSvc != NULL) {
        CloseServiceHandle(hSvc);
        CloseServiceHandle(hScm);
        return TRUE;
    }
    CloseServiceHandle(hScm);
    return FALSE;
}

static BOOL launchCmdLine(LPCWSTR cmdLine, BOOL wait, DWORD *outExitCode) {
    SIZE_T len;
    LPWSTR mutableCmd;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    BOOL ok;

    if (cmdLine == NULL || cmdLine[0] == L'\0') {
        return FALSE;
    }

    len = (SIZE_T)lstrlenW(cmdLine);
    mutableCmd = (LPWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (len + 1) * sizeof(WCHAR));
    if (mutableCmd == NULL) {
        return FALSE;
    }
    lstrcpyW(mutableCmd, cmdLine);

    zeroMem(&si, sizeof(si));
    si.cb = sizeof(si);
    zeroMem(&pi, sizeof(pi));

    ok = CreateProcessW(NULL, mutableCmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    HeapFree(GetProcessHeap(), 0, mutableCmd);
    if (!ok) {
        logMessageWithULong(L"CreateProcessW failed, error: ", GetLastError());
        return FALSE;
    }

    if (wait) {
        DWORD code = 0;
        WaitForSingleObject(pi.hProcess, INFINITE);
        if (GetExitCodeProcess(pi.hProcess, &code) && outExitCode != NULL) {
            *outExitCode = code;
        }
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return TRUE;
}

static BOOL extractFirstArgPath(LPCWSTR cmdLine, WCHAR *outPath, SIZE_T cap) {
    LPCWSTR p = cmdLine;
    SIZE_T idx = 0;

    if (p == NULL || cap < 2) {
        return FALSE;
    }
    while (*p == L' ' || *p == L'\t') {
        p++;
    }
    if (*p == L'\0') {
        return FALSE;
    }

    if (*p == L'"') {
        p++;
        while (*p != L'\0' && *p != L'"') {
            if (idx + 1 >= cap) {
                return FALSE;
            }
            outPath[idx++] = *p++;
        }
    } else {
        while (*p != L'\0' && *p != L' ' && *p != L'\t') {
            if (idx + 1 >= cap) {
                return FALSE;
            }
            outPath[idx++] = *p++;
        }
    }
    outPath[idx] = L'\0';
    return idx > 0;
}

static BOOL readExact(HANDLE hFile, void *buf, DWORD len) {
    BYTE *p = (BYTE *)buf;
    DWORD remaining = len;
    while (remaining > 0) {
        DWORD got = 0;
        if (!ReadFile(hFile, p, remaining, &got, NULL) || got == 0) {
            return FALSE;
        }
        p += got;
        remaining -= got;
    }
    return TRUE;
}

static BOOL writeExact(HANDLE hFile, const void *buf, DWORD len) {
    const BYTE *p = (const BYTE *)buf;
    DWORD remaining = len;
    while (remaining > 0) {
        DWORD put = 0;
        if (!WriteFile(hFile, p, remaining, &put, NULL) || put == 0) {
            return FALSE;
        }
        p += put;
        remaining -= put;
    }
    return TRUE;
}

static DWORD readLe32(const BYTE *b) {
    return (DWORD)b[0] | ((DWORD)b[1] << 8) | ((DWORD)b[2] << 16) | ((DWORD)b[3] << 24);
}

static WORD readLe16(const BYTE *b) {
    return (WORD)((WORD)b[0] | ((WORD)b[1] << 8));
}

// 从 VMware Tools setup.exe 尾部的 RWMV 明文归档就地提取内嵌 instmsiw.exe（Windows Installer 3.1）
static BOOL extractEmbeddedInstMsi(LPCWSTR setupPath, LPCWSTR outPath) {
    HANDLE hIn = INVALID_HANDLE_VALUE;
    HANDLE hOut = INVALID_HANDLE_VALUE;
    BYTE dosHdr[64];
    BYTE ntHdr[24];
    BYTE secHdr[40];
    BYTE rwmvHdr[8];
    BYTE entryBuf[268];
    DWORD peOff;
    WORD numSec;
    WORD optSize;
    DWORD overlayOff = 0;
    DWORD fileCount;
    DWORD dataOff;
    DWORD targetOff = 0;
    DWORD targetSize = 0;
    DWORD i;
    BYTE *copyBuf = NULL;
    BOOL ok = FALSE;

    hIn = CreateFileW(setupPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hIn == INVALID_HANDLE_VALUE) {
        logMessageWithULong(L"extractEmbeddedInstMsi: CreateFileW(setup) failed, error: ", GetLastError());
        return FALSE;
    }

    if (!readExact(hIn, dosHdr, sizeof(dosHdr)) || dosHdr[0] != 'M' || dosHdr[1] != 'Z') {
        goto cleanup;
    }
    peOff = readLe32(dosHdr + 0x3C);
    if (SetFilePointer(hIn, (LONG)peOff, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        goto cleanup;
    }
    if (!readExact(hIn, ntHdr, sizeof(ntHdr)) ||
        ntHdr[0] != 'P' || ntHdr[1] != 'E' || ntHdr[2] != 0 || ntHdr[3] != 0) {
        goto cleanup;
    }
    numSec = readLe16(ntHdr + 6);
    optSize = readLe16(ntHdr + 20);
    if (numSec == 0 || numSec > 64) {
        goto cleanup;
    }

    if (SetFilePointer(hIn, (LONG)(peOff + 24 + optSize), NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        goto cleanup;
    }
    for (i = 0; i < numSec; i++) {
        DWORD rawSize;
        DWORD rawPtr;
        if (!readExact(hIn, secHdr, sizeof(secHdr))) {
            goto cleanup;
        }
        rawSize = readLe32(secHdr + 16);
        rawPtr = readLe32(secHdr + 20);
        if (rawSize > 0 && rawPtr + rawSize > overlayOff) {
            overlayOff = rawPtr + rawSize;
        }
    }
    if (overlayOff == 0) {
        goto cleanup;
    }

    if (SetFilePointer(hIn, (LONG)overlayOff, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        goto cleanup;
    }
    if (!readExact(hIn, rwmvHdr, sizeof(rwmvHdr)) ||
        rwmvHdr[0] != 'R' || rwmvHdr[1] != 'W' || rwmvHdr[2] != 'M' || rwmvHdr[3] != 'V') {
        writeLogRaw(L"extractEmbeddedInstMsi: setup.exe overlay is not RWMV archive");
        goto cleanup;
    }

    fileCount = readLe32(rwmvHdr + 4);
    if (fileCount == 0 || fileCount > 32) {
        goto cleanup;
    }

    dataOff = overlayOff + 8 + fileCount * 268;
    for (i = 0; i < fileCount; i++) {
        DWORD szLow;
        DWORD szHigh;
        if (!readExact(hIn, entryBuf, sizeof(entryBuf))) {
            goto cleanup;
        }
        entryBuf[259] = '\0';
        szLow = readLe32(entryBuf + 260);
        szHigh = readLe32(entryBuf + 264);
        if (szHigh != 0 || szLow > 64 * 1024 * 1024) {
            goto cleanup;
        }
        if (lstrcmpiA((LPCSTR)entryBuf, "instmsiw.exe") == 0) {
            targetOff = dataOff;
            targetSize = szLow;
            break;
        }
        dataOff += szLow;
    }

    if (targetSize < 1024) {
        writeLogRaw(L"extractEmbeddedInstMsi: instmsiw.exe entry not found in RWMV archive");
        goto cleanup;
    }

    if (SetFilePointer(hIn, (LONG)targetOff, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        goto cleanup;
    }

    copyBuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 32768);
    if (copyBuf == NULL) {
        goto cleanup;
    }

    hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) {
        logMessageWithULong(L"extractEmbeddedInstMsi: CreateFileW(out) failed, error: ", GetLastError());
        goto cleanup;
    }

    {
        DWORD remaining = targetSize;
        BOOL firstChunk = TRUE;
        while (remaining > 0) {
            DWORD chunk = remaining > 32768 ? 32768 : remaining;
            if (!readExact(hIn, copyBuf, chunk)) {
                goto cleanup;
            }
            if (firstChunk) {
                firstChunk = FALSE;
                if (chunk < 2 || copyBuf[0] != 'M' || copyBuf[1] != 'Z') {
                    writeLogRaw(L"extractEmbeddedInstMsi: extracted payload is not a valid PE");
                    goto cleanup;
                }
            }
            if (!writeExact(hOut, copyBuf, chunk)) {
                goto cleanup;
            }
            remaining -= chunk;
        }
    }

    ok = TRUE;

cleanup:
    if (hOut != INVALID_HANDLE_VALUE) {
        CloseHandle(hOut);
        if (!ok) {
            DeleteFileW(outPath);
        }
    }
    if (copyBuf != NULL) {
        HeapFree(GetProcessHeap(), 0, copyBuf);
    }
    if (hIn != INVALID_HANDLE_VALUE) {
        CloseHandle(hIn);
    }
    return ok;
}

static void tryPreInstallMsi31FromSetup(LPCWSTR restCmd) {
    WCHAR setupPath[MAX_PATH + 32];
    WCHAR instMsiPath[MAX_PATH + 32];
    WCHAR instCmd[MAX_PATH + 64];
    DWORD tmpLen;
    SIZE_T pos;
    DWORD msiExit = 1;

    if (!isMsiVersionBelow31()) {
        return;
    }

    zeroMem(setupPath, sizeof(setupPath));
    if (!extractFirstArgPath(restCmd, setupPath, MAX_PATH + 32)) {
        return;
    }

    zeroMem(instMsiPath, sizeof(instMsiPath));
    tmpLen = GetTempPathW(MAX_PATH, instMsiPath);
    if (tmpLen == 0 || tmpLen >= MAX_PATH) {
        return;
    }
    pos = tmpLen;
    if (instMsiPath[pos - 1] != L'\\' && instMsiPath[pos - 1] != L'/') {
        appendWideChar(instMsiPath, MAX_PATH + 32, &pos, L'\\');
    }
    appendWideStr(instMsiPath, MAX_PATH + 32, &pos, L"vmw_instmsiw.exe");

    if (!extractEmbeddedInstMsi(setupPath, instMsiPath)) {
        return;
    }

    writeLogRaw(L"Extracted instmsiw.exe from setup.exe, pre-installing Windows Installer 3.1");

    pos = 0;
    instCmd[0] = L'\0';
    appendWideChar(instCmd, MAX_PATH + 64, &pos, L'"');
    appendWideStr(instCmd, MAX_PATH + 64, &pos, instMsiPath);
    appendWideStr(instCmd, MAX_PATH + 64, &pos, L"\" /quiet /norestart");

    if (launchCmdLine(instCmd, TRUE, &msiExit)) {
        logMessageWithULong(L"Pre-install instmsiw.exe exited with code: ", msiExit);
    }
    DeleteFileW(instMsiPath);

    logMsiVersion(L"msi.dll version after pre-install instmsiw.exe: ");
    writeLogRaw(L"Waiting 3s for Windows Installer 3.1 service stabilization");
    Sleep(3000);
}

// 托管启动 upgrader.exe：仅在 32 位 Pre-Vista 且 msi.dll < 3.1 时安装一次性 IFEO 拦截，其余系统零干预直通
static UINT runUpgraderWrapper(BOOL wow64, LPCWSTR restCmd) {
    WCHAR debuggerCmd[MAX_PATH + 32];
    DWORD exitCode = 1;

    if (restCmd == NULL || restCmd[0] == L'\0') {
        return 1;
    }

    if (wow64 || isVersionAtLeast(6, 0) || !isMsiVersionBelow31()) {
        return launchCmdLine(restCmd, FALSE, NULL) ? 0 : 1;
    }

    ensureLogStarted(wow64);
    logMsiVersion(L"Pre-Vista MSI < 3.1 detected before upgrader, msi.dll version: ");

    zeroMem(debuggerCmd, sizeof(debuggerCmd));
    if (!buildSelfDebuggerCmd(debuggerCmd, MAX_PATH + 32) || !installSetupIfeo(debuggerCmd)) {
        writeLogRaw(L"Falling back to direct upgrader launch without IFEO wrapper");
        return launchCmdLine(restCmd, FALSE, NULL) ? 0 : 1;
    }

    writeLogRaw(L"Installed temporary IFEO wrapper for setup.exe, launching upgrader");
    if (!launchCmdLine(restCmd, TRUE, &exitCode)) {
        cleanupSetupIfeoIfOwned(debuggerCmd);
        return 1;
    }

    cleanupSetupIfeoIfOwned(debuggerCmd);
    logMessageWithULong(L"Upgrader exited with code: ", exitCode);
    return exitCode;
}

// 由 IFEO 拦截拉起：先摘除 IFEO 钩子，预装内嵌 instmsiw.exe 避免 setup.exe 报 1601 并向宿主机发 21004；若仍未装上 VMTools 则兜底重试一次
static UINT runSetupWrapper(BOOL wow64, LPCWSTR restCmd) {
    WCHAR debuggerCmd[MAX_PATH + 32];
    DWORD exitCode1 = 1;
    DWORD exitCode2 = 1;

    zeroMem(debuggerCmd, sizeof(debuggerCmd));
    if (buildSelfDebuggerCmd(debuggerCmd, MAX_PATH + 32)) {
        cleanupSetupIfeoIfOwned(debuggerCmd);
    }

    ensureLogStarted(wow64);
    writeLogRaw(L"IFEO setup.exe wrapper invoked, hook removed");
    logMsiVersion(L"msi.dll version before pre-install: ");

    if (restCmd == NULL || restCmd[0] == L'\0') {
        writeLogRaw(L"Missing target setup.exe command line");
        return 1;
    }

    tryPreInstallMsi31FromSetup(restCmd);

    if (!launchCmdLine(restCmd, TRUE, &exitCode1)) {
        return 1;
    }
    logMessageWithULong(L"1st setup.exe exited with code: ", exitCode1);
    logMsiVersion(L"msi.dll version after 1st setup.exe: ");

    if (isServiceInstalled(L"VMTools")) {
        writeLogRaw(L"VMTools service installed after 1st setup.exe");
        return exitCode1;
    }

    writeLogRaw(L"VMTools service not found after 1st setup.exe, waiting 3s and retrying once");
    Sleep(3000);

    if (!launchCmdLine(restCmd, TRUE, &exitCode2)) {
        return exitCode1;
    }
    logMessageWithULong(L"2nd setup.exe exited with code: ", exitCode2);
    logMsiVersion(L"msi.dll version after 2nd setup.exe: ");
    return exitCode2;
}

static UINT runStorePwd(void) {
    WCHAR iniPath[MAX_PATH + 32];
    LPCWSTR restCmd = L"";
    int mode;
    BOOL wow64;
    BOOL clearPath;
    BOOL autologonEnabled;
    BOOL renamedAdmin = FALSE;
    REGSAM samDesired;
    HKEY hKey = NULL;
    LONG regErr;

    mode = parseModeAndRest(&restCmd);
    if (mode == STOREPWD_MODE_NONE) {
        return 1;
    }

    clearPath = (mode == STOREPWD_MODE_INSTALL || mode == STOREPWD_MODE_RENAME_ONLY);
    if (!enableSafePathSearching(clearPath)) {
        return 1;
    }

    wow64 = isRunningUnderWow64();

    if (mode == STOREPWD_MODE_UPGRADER_WRAPPER) {
        return runUpgraderWrapper(wow64, restCmd);
    }
    if (mode == STOREPWD_MODE_SETUP_WRAPPER) {
        return runSetupWrapper(wow64, restCmd);
    }

    // T-9 安装期阶段（[SetupParams] UserExecute）仅重命名内置管理员并同步 DefaultUserName，避免首次登录前生成 Administrator 配置目录
    if (mode == STOREPWD_MODE_RENAME_ONLY) {
        if (!isVersionAtLeast(6, 0)) {
            renameBuiltInAdminFromSif(wow64, TRUE);
        }
        return 0;
    }

    zeroMem(iniPath, sizeof(iniPath));
    if (!buildSiblingPath(iniPath, MAX_PATH + 32, L"StorePwd.ini")) {
        return 1;
    }

    autologonEnabled = (GetPrivateProfileIntW(L"Autologon", L"Enabled", 0, iniPath) == 1);

    if (!isVersionAtLeast(6, 0)) {
        renamedAdmin = renameBuiltInAdminFromSif(wow64, FALSE);
    }

    if (!autologonEnabled) {
        return renamedAdmin ? 0 : 1;
    }

    ensureLogStarted(wow64);

    writeLogRaw(L"Opening Winlogon key");
    samDesired = KEY_QUERY_VALUE | KEY_SET_VALUE;
    if (wow64) {
        samDesired |= KEY_WOW64_64KEY;
    }

    regErr = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        0,
        samDesired,
        &hKey
    );
    if (regErr != ERROR_SUCCESS) {
        logMessageWithLong(L"Couldn't open Winlogon key, error: ", regErr);
        return 1;
    }

    if (!isVersionAtLeast(6, 0)) {
        if (!isVersionAtLeast(5, 2)) {
            DWORD valType = 0;
            DWORD cbData = 0;
            LPWSTR pwdBuf;
            ULONG lsaErr;

            writeLogRaw(L"Querying for size of DefaultPassword value");
            regErr = RegQueryValueExW(hKey, L"DefaultPassword", NULL, &valType, NULL, &cbData);
            if (regErr != ERROR_SUCCESS) {
                logMessageWithLong(L"RegQueryValueEx failed, error: ", regErr);
                RegCloseKey(hKey);
                return 1;
            }
            if (valType != REG_SZ) {
                logMessageWithULong(L"Got unexpected data type: ", valType);
                RegCloseKey(hKey);
                return 1;
            }

            pwdBuf = (LPWSTR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cbData + sizeof(WCHAR));
            if (pwdBuf == NULL) {
                RegCloseKey(hKey);
                return 1;
            }

            writeLogRaw(L"Querying for contents of DefaultPassword value");
            regErr = RegQueryValueExW(hKey, L"DefaultPassword", NULL, &valType, (LPBYTE)pwdBuf, &cbData);
            if (regErr != ERROR_SUCCESS) {
                logMessageWithLong(L"RegQueryValueEx failed, error: ", regErr);
                zeroMem(pwdBuf, cbData + sizeof(WCHAR));
                HeapFree(GetProcessHeap(), 0, pwdBuf);
                RegCloseKey(hKey);
                return 1;
            }

            lsaErr = setAutologonPassword(pwdBuf);
            zeroMem(pwdBuf, cbData + sizeof(WCHAR));
            HeapFree(GetProcessHeap(), 0, pwdBuf);
            if (lsaErr != 0) {
                logMessageWithULong(L"SetAutologonPassword failed, retval: ", lsaErr);
                RegCloseKey(hKey);
                return 1;
            }

            writeLogRaw(L"Deleting DefaultPassword value");
            regErr = RegDeleteValueW(hKey, L"DefaultPassword");
            if (regErr != ERROR_SUCCESS) {
                logMessageWithLong(L"Warning: RegDeleteValue(DefaultPassword) failed, error: ", regErr);
            }
        }

        {
            const WCHAR oneVal[2] = { L'1', L'\0' };
            writeLogRaw(L"Setting AutoAdminLogon value");
            regErr = RegSetValueExW(hKey, L"AutoAdminLogon", 0, REG_SZ, (const BYTE *)oneVal, sizeof(oneVal));
            if (regErr != ERROR_SUCCESS) {
                logMessageWithLong(L"Warning: RegSetValueEx failed, error: ", regErr);
            }
        }
    }

    writeLogRaw(L"Deleting AutoLogonCount value");
    regErr = RegDeleteValueW(hKey, L"AutoLogonCount");
    if (regErr != ERROR_SUCCESS) {
        logMessageWithLong(L"Warning: RegDeleteValue(AutoLogonCount) failed, error: ", regErr);
    }

    RegCloseKey(hKey);
    return 0;
}

void storePwdEntry(void) {
    ExitProcess(runStorePwd());
}
