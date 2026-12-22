/*
 * Self anti-debug — only "is OUR process being debugged?"
 * Does not scan for x64dbg/IDA windows or other processes (lab tools OK).
 */

#include "pnm_protect.h"

#include <winternl.h>

#pragma comment(lib, "ntdll.lib")

typedef NTSTATUS(NTAPI* NtQueryInformationProcess_t)(
    HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtSetInformationThread_t)(
    HANDLE, ULONG, PVOID, ULONG);

enum {
    ProcessDebugPort_         = 7,
    ProcessDebugObjectHandle_ = 30,
    ProcessDebugFlags_        = 31,
    ThreadHideFromDebugger_   = 0x11,
};

#ifdef _WIN64
static constexpr size_t kPebBeingDebugged = 0x02;
#else
#error "x64 only"
#endif

static NtQueryInformationProcess_t pnm_ntqip() {
    static NtQueryInformationProcess_t fn = nullptr;
    if (!fn) {
        fn = reinterpret_cast<NtQueryInformationProcess_t>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    }
    return fn;
}

static NtSetInformationThread_t pnm_ntsit() {
    static NtSetInformationThread_t fn = nullptr;
    if (!fn) {
        fn = reinterpret_cast<NtSetInformationThread_t>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationThread"));
    }
    return fn;
}

BOOL PnmHideThreadFromDebugger(HANDLE thread) {
    if (!thread) thread = GetCurrentThread();
    auto fn = pnm_ntsit();
    if (!fn) return FALSE;
    return fn(thread, ThreadHideFromDebugger_, nullptr, 0) >= 0;
}

uint32_t PnmAntiDebugSelf(void) {
    uint32_t t = 0;

    if (IsDebuggerPresent()) t |= PNM_THREAT_DEBUGGER;

    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
        t |= PNM_THREAT_REMOTE_DEBUG;

    /* PEB.BeingDebugged */
    BYTE* peb = reinterpret_cast<BYTE*>(__readgsqword(0x60));
    if (peb && peb[kPebBeingDebugged])
        t |= PNM_THREAT_DEBUGGER;

    auto ntq = pnm_ntqip();
    if (ntq) {
        ULONG_PTR port = 0;
        if (ntq(GetCurrentProcess(), ProcessDebugPort_, &port, sizeof(port), nullptr) >= 0
            && port) {
            t |= PNM_THREAT_REMOTE_DEBUG;
        }

        HANDLE dbgObj = nullptr;
        if (ntq(GetCurrentProcess(), ProcessDebugObjectHandle_, &dbgObj, sizeof(dbgObj), nullptr) >= 0
            && dbgObj) {
            t |= PNM_THREAT_REMOTE_DEBUG;
            CloseHandle(dbgObj);
        }

        /*
         * ProcessDebugFlags: 0 often means debugger — but also FP on some builds.
         * Only count it when combined with another debug signal (checked by caller OR here
         * only if port already set). Skip alone to avoid lab false positives.
         */
    }

    /* Hardware BP on OUR thread */
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
            t |= PNM_THREAT_PATCH; /* treat HWBP on us as tamper */
    }

    PnmHideThreadFromDebugger(nullptr);
    return t;
}
