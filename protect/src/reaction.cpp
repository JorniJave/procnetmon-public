/*
 * Reaction: on tamper → poison + clean ExitProcess.
 * No deferred crash, no silent HWID (council / product policy).
 */

#include "pnm_protect.h"

#include <stdio.h>
#include <string.h>

volatile LONG g_pnm_poison = 0;

void PnmCloseOnTamper(uint32_t threats) {
    if (!threats) return;
    InterlockedExchange(&g_pnm_poison, 1);
    /* Quiet exit — no MessageBox (doesn't teach the check site via UI string) */
    ExitProcess(ERROR_INVALID_DATA);
}

static BOOL path_beside_self(const wchar_t* name, wchar_t out[MAX_PATH]) {
    if (!GetModuleFileNameW(nullptr, out, MAX_PATH)) return FALSE;
    wchar_t* slash = wcsrchr(out, L'\\');
    if (!slash) return FALSE;
    slash[1] = 0;
    wcsncat_s(out, MAX_PATH, name, _TRUNCATE);
    return TRUE;
}

uint32_t PnmProtectBootstrap(const PnmProtectConfig* cfg, PnmThreatReport* out) {
    PnmProtectConfig local = {};
    local.reaction = PNM_REACT_CLEAN_EXIT;
    local.buildId = "protect-2.0";
    if (!cfg) cfg = &local;

    uint32_t t = 0;
    t |= PnmAntiDebugSelf();
    t |= PnmDetectPatchInModule(nullptr);
    t |= PnmDetectInjectInProcess(nullptr);

    wchar_t manifest[MAX_PATH] = {};
    const wchar_t* man = cfg->integrityManifestPath;
    if (!man) {
        if (path_beside_self(L"protect-integrity.json", manifest))
            man = manifest;
    }
    if (man && GetFileAttributesW(man) != INVALID_FILE_ATTRIBUTES) {
        t |= PnmIntegrityThreat(man);
    }
    /* If manifest missing in packaged build — treat as integrity fail.
     * Dev: allow missing (file not found) so local builds work without hashes. */
    else if (man) {
        /* path set but missing — only fail when explicitly configured */
        if (cfg->integrityManifestPath)
            t |= PNM_THREAT_INTEGRITY;
    }

    if (out) {
        out->flags = t;
        out->tickDetected = GetTickCount();
        snprintf(out->detail, sizeof(out->detail), "threats=0x%08X", t);
    }

    if (t) {
        InterlockedExchange(&g_pnm_poison, 1);
        /* Caller may ExitProcess; wipe nothing on fail path */
        return t;
    }

    /* Clean path: optional metadata wipe on loader image only */
    PnmWipeExportNames(nullptr);
    PnmWipePeHeaders(nullptr);
    return 0;
}

uint32_t PnmWatchChild(HANDLE process, DWORD pollMs) {
    if (!process) return 0;
    if (!pollMs) pollMs = 1500;

    for (;;) {
        DWORD wait = WaitForSingleObject(process, pollMs);
        if (wait == WAIT_OBJECT_0) return 0; /* child exited */
        if (wait != WAIT_TIMEOUT) return 0;

        uint32_t t = 0;
        BOOL remote = FALSE;
        if (CheckRemoteDebuggerPresent(process, &remote) && remote)
            t |= PNM_THREAT_REMOTE_DEBUG;
        t |= PnmDetectInjectInProcess(process);

        if (t) {
            InterlockedExchange(&g_pnm_poison, 1);
            TerminateProcess(process, ERROR_INVALID_DATA);
            return t;
        }
    }
}
