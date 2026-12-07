// SPDX-License-Identifier: MIT
// 32 位通用版 storePwd.exe（兼容 Windows 2000 ~ Windows 11 全部 32/64 位系统）

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ntsecapi.h>

#ifndef POLICY_CREATE_SECRET
#define POLICY_CREATE_SECRET 0x00000020L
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

static WCHAR g_logPath[MAX_PATH + 32];
static WCHAR g_logBuf[1024];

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
        0,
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
static BOOL enableSafePathSearching(void) {
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32");
    PFN_SetSearchPathMode fnSetSearchPathMode;
    PFN_SetDefaultDllDirectories fnSetDefaultDllDirs;
    PFN_SetDllDirectoryW fnSetDllDirectoryW;

    if (!SetEnvironmentVariableW(L"PATH", NULL)) {
        writeStderrA("Panic:  WinUtil_EnableSafePathSearching: SetEnvironmentVariableW of PATH failed\n");
        return FALSE;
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

static BOOL hasInstallFlag(void) {
    LPCWSTR p = GetCommandLineW();
    WCHAR arg1[16];
    SIZE_T idx = 0;
    BOOL inQuotes = FALSE;

    if (p == NULL) {
        return FALSE;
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
        return FALSE;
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
            return FALSE;
        }
        arg1[idx++] = *p++;
    }
    arg1[idx] = L'\0';
    return lstrcmpW(arg1, L"-i") == 0;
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

static UINT runStorePwd(void) {
    WCHAR iniPath[MAX_PATH + 32];
    OSVERSIONINFOW osvi;
    BOOL wow64;
    REGSAM samDesired;
    HKEY hKey = NULL;
    LONG regErr;

    if (!enableSafePathSearching()) {
        return 1;
    }

    if (!hasInstallFlag()) {
        return 1;
    }

    zeroMem(iniPath, sizeof(iniPath));
    if (!buildSiblingPath(iniPath, MAX_PATH + 32, L"StorePwd.ini")) {
        return 1;
    }

    if (GetPrivateProfileIntW(L"Autologon", L"Enabled", 0, iniPath) != 1) {
        return 1;
    }

    initLogPath();
    logStartBanner();

    wow64 = isRunningUnderWow64();

    zeroMem(&osvi, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
#pragma warning(push)
#pragma warning(disable: 4996)
    if (GetVersionExW(&osvi)) {
        logOsVersion(osvi.dwMajorVersion, osvi.dwMinorVersion, wow64 ? 64 : 32);
    }
#pragma warning(pop)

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
