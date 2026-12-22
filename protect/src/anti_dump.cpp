/*
 * Module 1 — Anti-Dump: PE header / export-name wipe in the current process.
 *
 * Target tools: Scylla, ExtremeDumper, Process Hacker "Save dump",
 *               many x64dbg dump plugins that re-parse MZ/PE from ImageBase.
 *
 * Limits (honest):
 *  - Kernel dumpers / MiniDumpWriteDump with full memory still capture .text.
 *  - Electron/Chromium child processes are separate images — wipe only THIS module.
 *  - Call AFTER GetProcAddress / delay-load resolution for this binary.
 *
 * Flags: compile with /GS- on this TU only if you measure stack cookies in headers
 *        (not required). Prefer leaving /GS on.
 */

#include "pnm_protect.h"

#include <winnt.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#endif

static DWORD pnm_section_protect(DWORD chars) {
    const bool exec = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
    const bool write = (chars & IMAGE_SCN_MEM_WRITE) != 0;
    const bool read = (chars & IMAGE_SCN_MEM_READ) != 0;
    if (exec && write) return PAGE_EXECUTE_READWRITE;
    if (exec && read)  return PAGE_EXECUTE_READ;
    if (exec)          return PAGE_EXECUTE;
    if (write)         return PAGE_READWRITE;
    if (read)          return PAGE_READONLY;
    return PAGE_NOACCESS;
}

BOOL PnmWipePeHeaders(HMODULE module) {
    if (!module) {
        module = GetModuleHandleW(nullptr);
    }
    if (!module) return FALSE;

    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;

    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
        reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    /* Header size: SizeOfHeaders covers DOS+NT+section table (usually). */
    SIZE_T wipeSize = nt->OptionalHeader.SizeOfHeaders;
    if (wipeSize < 0x200) wipeSize = 0x1000; /* floor: one page */
    if (wipeSize > 0x10000) wipeSize = 0x10000;

    DWORD oldProt = 0;
    if (!VirtualProtect(module, wipeSize, PAGE_READWRITE, &oldProt)) {
        return FALSE;
    }

    /* Overwrite with non-zero junk — zeros are a Scylla heuristic tip-off too. */
    volatile BYTE* p = reinterpret_cast<volatile BYTE*>(module);
    ULONG seed = GetTickCount() ^ 0xA5A5A5A5u;
    for (SIZE_T i = 0; i < wipeSize; ++i) {
        seed = seed * 1664525u + 1013904223u;
        p[i] = static_cast<BYTE>((seed >> 16) ^ 0xCC);
    }

    DWORD ignore = 0;
    VirtualProtect(module, wipeSize, PAGE_READONLY, &ignore);

    /*
     * Optional hardening: mark first page NOACCESS after wipe.
     * Some CRT/delay-load paths still touch headers — keep READONLY by default.
     * Uncomment for harder anti-dump at risk of rare AV faults:
     *
     * VirtualProtect(module, 0x1000, PAGE_NOACCESS, &ignore);
     */
    (void)pnm_section_protect;
    return TRUE;
}

BOOL PnmWipeExportNames(HMODULE module) {
    if (!module) module = GetModuleHandleW(nullptr);
    if (!module) return FALSE;

    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
        reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return TRUE; /* nothing to wipe */

    auto* exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
        reinterpret_cast<BYTE*>(module) + dir.VirtualAddress);

    DWORD oldProt = 0;
    if (!VirtualProtect(exp, dir.Size, PAGE_READWRITE, &oldProt)) return FALSE;

    /* Kill name RVAs / name strings — keep ordinals so GetProcAddress by ordinal may still work */
    if (exp->AddressOfNames && exp->NumberOfNames) {
        auto* names = reinterpret_cast<DWORD*>(
            reinterpret_cast<BYTE*>(module) + exp->AddressOfNames);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            if (!names[i]) continue;
            char* s = reinterpret_cast<char*>(reinterpret_cast<BYTE*>(module) + names[i]);
            while (*s) *s++ = '\0';
            names[i] = 0;
        }
    }
    exp->Name = 0;
    exp->NumberOfNames = 0;
    exp->AddressOfNames = 0;
    exp->AddressOfNameOrdinals = 0;

    DWORD ignore = 0;
    VirtualProtect(exp, dir.Size, oldProt, &ignore);
    return TRUE;
}
