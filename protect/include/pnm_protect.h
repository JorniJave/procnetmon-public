#pragma once
/*
 * ProcNetMon Protect — self-integrity gate (x64 / MSVC).
 *
 * Policy (council + product):
 *  - Detect PATCH / INJECTION / DEBUGGER on OUR process (or child we spawn).
 *  - If tampered → close the app cleanly. No delayed crash, no silent HWID.
 *  - Do NOT blacklist Wireshark / Fiddler / Process Hacker / Frida / x64dbg
 *    running on the machine for lab work on OTHER targets.
 *
 * Does NOT rewrite Electron/Python business logic.
 */

#ifndef PNM_PROTECT_H
#define PNM_PROTECT_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include <windows.h>

enum PnmThreat : uint32_t {
    PNM_THREAT_NONE         = 0,
    PNM_THREAT_DEBUGGER     = 1u << 0,  /* debugger attached to THIS process */
    PNM_THREAT_REMOTE_DEBUG = 1u << 1,  /* debug port / debug object on us */
    PNM_THREAT_PATCH        = 1u << 2,  /* INT3 / inline hook in our image */
    PNM_THREAT_INJECT       = 1u << 3,  /* foreign agent DLL mapped into us/child */
    PNM_THREAT_INTEGRITY    = 1u << 4,  /* on-disk file hash ≠ manifest */
};

/* Only clean exit — council banned deferred crash / silent HWID for lab SKU */
enum PnmReactionMode : uint32_t {
    PNM_REACT_CLEAN_EXIT = 0,
};

typedef struct PnmProtectConfig {
    const char* buildId;
    PnmReactionMode reaction;
    /* Absolute or beside-exe path to protect-integrity.json (UTF-16). NULL = auto */
    const wchar_t* integrityManifestPath;
} PnmProtectConfig;

typedef struct PnmThreatReport {
    uint32_t flags;
    DWORD    tickDetected;
    char     detail[256];
} PnmThreatReport;

extern volatile LONG g_pnm_poison;

/* ---- Anti-Dump (optional, loader image only) ---- */
BOOL PnmWipePeHeaders(HMODULE module /* NULL = exe */);
BOOL PnmWipeExportNames(HMODULE module);

/* ---- Self anti-debug (THIS process only) ---- */
uint32_t PnmAntiDebugSelf(void);
BOOL     PnmHideThreadFromDebugger(HANDLE thread /* NULL = current */);

/* ---- On-disk integrity (SHA-256 manifest) ---- */
/*
 * Manifest JSON (minimal, no deps):
 * {
 *   "algorithm": "sha256",
 *   "files": { "ProcNetMon.exe": "<64 hex>", "resources\\app.asar": "..." }
 * }
 * Paths are relative to the directory containing the manifest (or install root).
 */
BOOL     PnmVerifyIntegrityManifest(const wchar_t* manifestPath, char failPath[MAX_PATH]);
uint32_t PnmIntegrityThreat(const wchar_t* manifestPath);

/* ---- Injection into a process we care about ---- */
uint32_t PnmDetectInjectInProcess(HANDLE process /* NULL = current */);
uint32_t PnmDetectPatchInModule(HMODULE module /* NULL = exe */);

/* ---- Child watchdog ---- */
/*
 * Poll child for remote debugger + injected agent DLLs.
 * On threat: TerminateProcess(child) and return threat flags.
 * Returns 0 if child exited cleanly.
 */
uint32_t PnmWatchChild(HANDLE process, DWORD pollMs);

/* ---- In-memory blob template (unchanged utility) ---- */
typedef void (*PnmEntryFn)(void* user);
typedef struct PnmMemImage {
    void*  base;
    size_t size;
    PnmEntryFn entry;
} PnmMemImage;

BOOL PnmAllocExecAndRun(const void* payload, size_t payloadSize,
                        size_t entryOffset, void* user, PnmMemImage* out);
void PnmFreeMemImage(PnmMemImage* img);

/* ---- Sealed payload (AES-256-GCM payload.pnm) ---- */
BOOL PnmSealUnpackToResources(const wchar_t* appDir);
void PnmSealWipeSession(const wchar_t* appDir);
void PnmSealKeyToEnvHex(wchar_t outHex[65]); /* 64 hex chars + NUL */

/* ---- Orchestration ---- */
uint32_t PnmProtectBootstrap(const PnmProtectConfig* cfg, PnmThreatReport* out);
void     PnmCloseOnTamper(uint32_t threats); /* poison + ExitProcess */

#ifdef __cplusplus
}
#endif

#endif /* PNM_PROTECT_H */
