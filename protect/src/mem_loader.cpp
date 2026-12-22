/*
 * Module 4 — Safe in-memory execution template (VirtualAlloc + control transfer).
 *
 * This is NOT a full PE Manual Map / Reflective DLL loader.
 * Use for:
 *   - encrypted native shellcode / position-independent blob after AES decrypt
 *   - small gate routines kept off disk
 *
 * For a full PE payload you still need: section map, relocate, resolve IAT,
 * TLS callbacks, then entry — implement in a separate hardened mapper if needed.
 *
 * Electron + Python CANNOT be honestly "no-disk" via this path — see architecture note.
 */

#include "pnm_protect.h"

#include <string.h>

BOOL PnmAllocExecAndRun(const void* payload, size_t payloadSize,
                        size_t entryOffset, void* user, PnmMemImage* out) {
    if (!payload || !payloadSize || entryOffset >= payloadSize) return FALSE;
    if (out) {
        out->base = nullptr;
        out->size = 0;
        out->entry = nullptr;
    }

    /* Stage 1: RW commit */
    void* mem = VirtualAlloc(nullptr, payloadSize,
                             MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return FALSE;

    memcpy(mem, payload, payloadSize);

    /* Stage 2: flip to RX (W^X after write — harder for some RWX scanners) */
    DWORD old = 0;
    if (!VirtualProtect(mem, payloadSize, PAGE_EXECUTE_READ, &old)) {
        SecureZeroMemory(mem, payloadSize);
        VirtualFree(mem, 0, MEM_RELEASE);
        return FALSE;
    }

    FlushInstructionCache(GetCurrentProcess(), mem, payloadSize);

    auto entry = reinterpret_cast<PnmEntryFn>(
        reinterpret_cast<BYTE*>(mem) + entryOffset);

    if (out) {
        out->base = mem;
        out->size = payloadSize;
        out->entry = entry;
    }

    /* Transfer control — callee must not return into wiped stack secrets */
    entry(user);

    return TRUE;
}

void PnmFreeMemImage(PnmMemImage* img) {
    if (!img || !img->base) return;
    DWORD old = 0;
    VirtualProtect(img->base, img->size, PAGE_READWRITE, &old);
    SecureZeroMemory(img->base, img->size);
    VirtualFree(img->base, 0, MEM_RELEASE);
    img->base = nullptr;
    img->size = 0;
    img->entry = nullptr;
}
