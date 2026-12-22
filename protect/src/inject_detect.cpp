/*
 * Detect injection / agents mapped INTO a specific process (us or child).
 * Does NOT enumerate unrelated lab tools on the desktop.
 */

#include "pnm_protect.h"

#include <tlhelp32.h>
#include <string.h>

/* DLLs that mean someone hooked OUR process — not "Frida exists on disk" */
static const wchar_t* kBadModuleSubstr[] = {
    L"frida-agent",
    L"frida-gadget",
    L"frida-helper",
    L"minhook",
    L"easyhook",
    L"vehdebug",
    L"scyllahide",
    L"titanhide",
    L"sharpod",
    L"x64dbg",       /* injected plugin DLL name patterns */
    L"x32dbg",
    L"winhook",
    L"inject",
};

static void towlower_inplace(wchar_t* s) {
    for (; *s; ++s)
        if (*s >= L'A' && *s <= L'Z') *s = static_cast<wchar_t>(*s - L'A' + L'a');
}

static BOOL is_bad_module_name(const wchar_t* pathOrName) {
    wchar_t buf[MAX_PATH];
    wcsncpy_s(buf, pathOrName, _TRUNCATE);
    towlower_inplace(buf);
    for (const wchar_t* sub : kBadModuleSubstr) {
        if (wcsstr(buf, sub)) return TRUE;
    }
    return FALSE;
}

uint32_t PnmDetectInjectInProcess(HANDLE process) {
    DWORD pid = 0;
    if (!process || process == GetCurrentProcess()) {
        pid = GetCurrentProcessId();
        process = GetCurrentProcess();
    } else {
        pid = GetProcessId(process);
        if (!pid) return 0;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    uint32_t t = 0;
    MODULEENTRY32W me = { sizeof(me) };
    if (Module32FirstW(snap, &me)) {
        do {
            if (is_bad_module_name(me.szModule) || is_bad_module_name(me.szExePath)) {
                t |= PNM_THREAT_INJECT;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);

    /* Remote debugger attached to THIS handle? */
    if (process != GetCurrentProcess()) {
        BOOL remote = FALSE;
        if (CheckRemoteDebuggerPresent(process, &remote) && remote)
            t |= PNM_THREAT_REMOTE_DEBUG;
    }

    return t;
}

uint32_t PnmDetectPatchInModule(HMODULE module) {
    if (!module) module = GetModuleHandleW(nullptr);
    if (!module) return 0;

    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return PNM_THREAT_PATCH;

    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
        reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return PNM_THREAT_PATCH;

    /* Entry point region: dense INT3 ⇒ software BP / patch */
    DWORD epRva = nt->OptionalHeader.AddressOfEntryPoint;
    if (!epRva) return 0;
    const BYTE* ep = reinterpret_cast<const BYTE*>(module) + epRva;
    unsigned cc = 0;
    for (size_t i = 0; i < 32; ++i) {
        if (ep[i] == 0xCC) ++cc;
    }
    if (cc >= 6) return PNM_THREAT_PATCH;

    /* .text first page: look for unexpected JMP at start of known export-free region —
     * light heuristic only on our image base+headers already verified by integrity. */
    return 0;
}
