/*
 * ProcNetMon.exe (shipping name) — seal unlock + integrity + watchdog.
 *
 * 1) Anti-tamper self-check
 * 2) Decrypt resources/payload.pnm → app.asar + app/pnm
 * 3) Launch ProcNetMonCore.exe with PNM_RTK (lattice unlock)
 * 4) Watch child; on exit wipe decrypted session files
 */

#include "pnm_protect.h"

#include <stdio.h>
#include <string.h>

static BOOL file_exists(const wchar_t* path) {
    DWORD a = GetFileAttributesW(path);
    return (a != INVALID_FILE_ATTRIBUTES) && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static BOOL path_beside_self(const wchar_t* name, wchar_t out[MAX_PATH]) {
    if (!GetModuleFileNameW(nullptr, out, MAX_PATH)) return FALSE;
    wchar_t* slash = wcsrchr(out, L'\\');
    if (!slash) return FALSE;
    slash[1] = 0;
    wcsncat_s(out, MAX_PATH, name, _TRUNCATE);
    return TRUE;
}

static void dir_of_self(wchar_t out[MAX_PATH]) {
    GetModuleFileNameW(nullptr, out, MAX_PATH);
    wchar_t* slash = wcsrchr(out, L'\\');
    if (slash) *slash = 0;
}

static void quote_arg(wchar_t* dst, size_t dstcch, const wchar_t* arg) {
    if (wcschr(arg, L' ') || wcschr(arg, L'\t') || wcschr(arg, L'"')) {
        wcscat_s(dst, dstcch, L"\"");
        for (const wchar_t* p = arg; *p; ++p) {
            if (*p == L'"') wcscat_s(dst, dstcch, L"\\\"");
            else {
                wchar_t one[2] = { *p, 0 };
                wcscat_s(dst, dstcch, one);
            }
        }
        wcscat_s(dst, dstcch, L"\"");
    } else {
        wcscat_s(dst, dstcch, arg);
    }
}

int wmain(int argc, wchar_t** argv) {
    wchar_t appDir[MAX_PATH] = {};
    dir_of_self(appDir);

    wchar_t manifest[MAX_PATH] = {};
    path_beside_self(L"protect-integrity.json", manifest);

    PnmProtectConfig cfg = {};
    cfg.reaction = PNM_REACT_CLEAN_EXIT;
    cfg.buildId = "loader-2.1.0-seal";
    cfg.integrityManifestPath = file_exists(manifest) ? manifest : nullptr;

    PnmThreatReport report = {};
    uint32_t threats = PnmProtectBootstrap(&cfg, &report);
    if (threats || g_pnm_poison) {
        PnmCloseOnTamper(threats ? threats : PNM_THREAT_INTEGRITY);
    }

    /* Unlock sealed product code */
    if (!PnmSealUnpackToResources(appDir)) {
        PnmCloseOnTamper(PNM_THREAT_INTEGRITY);
    }

    wchar_t target[MAX_PATH] = {};
    if (!path_beside_self(L"ProcNetMonCore.exe", target) || !file_exists(target)) {
        /* legacy / unpackaged: Electron still named ProcNetMon.exe beside loader copy */
        if (!path_beside_self(L"ProcNetMon.exe", target) || !file_exists(target)) {
            PnmSealWipeSession(appDir);
            return ERROR_FILE_NOT_FOUND;
        }
        /* avoid re-executing ourselves */
        wchar_t self[MAX_PATH];
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        if (_wcsicmp(self, target) == 0) {
            PnmSealWipeSession(appDir);
            return ERROR_BAD_FORMAT;
        }
    }

    wchar_t rtk[65];
    PnmSealKeyToEnvHex(rtk);
    SetEnvironmentVariableW(L"PNM_RTK", rtk);

    wchar_t cmd[32768];
    cmd[0] = 0;
    quote_arg(cmd, 32768, target);
    for (int i = 1; i < argc; ++i) {
        wcscat_s(cmd, L" ");
        quote_arg(cmd, 32768, argv[i]);
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    /* inherit env so child sees PNM_RTK */
    if (!CreateProcessW(target, cmd, nullptr, nullptr, FALSE,
                        0, nullptr, appDir, &si, &pi)) {
        PnmSealWipeSession(appDir);
        SecureZeroMemory(rtk, sizeof(rtk));
        return static_cast<int>(GetLastError());
    }
    SecureZeroMemory(rtk, sizeof(rtk));
    SetEnvironmentVariableW(L"PNM_RTK", nullptr); /* clear from loader process */
    CloseHandle(pi.hThread);

    uint32_t childThreat = PnmWatchChild(pi.hProcess, 1500);
    CloseHandle(pi.hProcess);

    PnmSealWipeSession(appDir);

    if (childThreat) {
        PnmCloseOnTamper(childThreat);
    }
    return 0;
}
