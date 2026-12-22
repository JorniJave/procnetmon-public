/*
 * Decrypt resources/payload.pnm (AES-256-GCM) into resources/ for Electron session.
 * Format: see scripts/seal_payload.mjs (magic PNM2).
 */

#include "pnm_protect.h"
#include "seal_key.h"

#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "bcrypt.lib")

#pragma pack(push, 1)
struct PnmSealHdr {
    char     magic[4];
    uint32_t version;
    uint32_t flags;
    BYTE     nonce[12];
    BYTE     tag[16];
    uint64_t ctLen;
};
#pragma pack(pop)

static BOOL write_all(const wchar_t* path, const BYTE* data, size_t len) {
    /* ensure parent dirs */
    wchar_t dir[MAX_PATH];
    wcsncpy_s(dir, path, _TRUNCATE);
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) {
        *slash = 0;
        /* recursive create */
        for (wchar_t* p = dir; *p; ++p) {
            if (*p == L'\\') {
                *p = 0;
                CreateDirectoryW(dir, nullptr);
                *p = L'\\';
            }
        }
        CreateDirectoryW(dir, nullptr);
    }
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, static_cast<DWORD>(len), &wr, nullptr);
    CloseHandle(h);
    return ok && wr == len;
}

static BOOL aes_gcm_decrypt(const BYTE* nonce, const BYTE* tag,
                            const BYTE* ct, ULONG ctLen,
                            BYTE** outPlain, ULONG* outLen) {
    *outPlain = nullptr;
    *outLen = 0;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    BOOL ok = FALSE;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0)
        return FALSE;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0)
        goto done;
    if (BCryptGenerateSymmetricKey(alg, &key, nullptr, 0,
                                   (PUCHAR)PNM_SEAL_KEY, PNM_SEAL_KEY_LEN, 0) < 0)
        goto done;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = (PUCHAR)nonce;
    ai.cbNonce = 12;
    ai.pbTag = (PUCHAR)tag;
    ai.cbTag = 16;

    ULONG cbResult = 0;
    BYTE* plain = static_cast<BYTE*>(malloc(ctLen ? ctLen : 1));
    if (!plain) goto done;
    NTSTATUS st = BCryptDecrypt(key, (PUCHAR)ct, ctLen, &ai, nullptr, 0,
                                plain, ctLen, &cbResult, 0);
    if (st < 0) {
        free(plain);
        goto done;
    }
    *outPlain = plain;
    *outLen = cbResult;
    ok = TRUE;

done:
    if (key) BCryptDestroyKey(key);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

/* Minimal gzip inflate via RtlDecompressBuffer is awkward; use Windows Cabinet?
 * Prefer: payload flags bit0 = gzip — call zlib from Node only.
 * For native: if gzip, shell out is bad. Bundle miniz OR require uncompressed.
 *
 * Practical approach: seal_payload writes flags=1 gzip; loader uses
 * CreateProcess-less inflate via compress API (unofficial) —
 * Better: dual-write — also store raw for native, OR link zlib.
 *
 * Use Windows 10+ undocumented? No.
 * Simplest fix: change seal to store UNCOMPRESSED pack (flags=0) for loader
 * compatibility, OR embed miniz.c.
 *
 * I'll embed a tiny inflate stub using compress.lib Cabinet? 
 * Actually use `flags=0` path in seal_payload by default for native decrypt,
 * and optionally gzip in Node-only tools.
 *
 * Changing seal_payload to flags=0 uncompressed for reliability.
 */

static BOOL unpack_bundle(const BYTE* data, size_t len, const wchar_t* resDir) {
    size_t off = 0;
    while (off + 12 <= len) {
        uint32_t pathLen = *reinterpret_cast<const uint32_t*>(data + off);
        uint64_t fileLen = *reinterpret_cast<const uint64_t*>(data + off + 4);
        off += 12;
        if (pathLen > 1024 || off + pathLen + fileLen > len) return FALSE;
        char relUtf8[1025];
        memcpy(relUtf8, data + off, pathLen);
        relUtf8[pathLen] = 0;
        off += pathLen;
        const BYTE* fileData = data + off;
        off += static_cast<size_t>(fileLen);

        wchar_t relW[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, relUtf8, -1, relW, MAX_PATH);
        for (wchar_t* p = relW; *p; ++p)
            if (*p == L'/') *p = L'\\';

        wchar_t full[MAX_PATH];
        swprintf_s(full, L"%s\\%s", resDir, relW);
        if (!write_all(full, fileData, static_cast<size_t>(fileLen))) return FALSE;
    }
    return TRUE;
}

BOOL PnmSealUnpackToResources(const wchar_t* appDir) {
    wchar_t payload[MAX_PATH];
    swprintf_s(payload, L"%s\\resources\\payload.pnm", appDir);
    if (GetFileAttributesW(payload) == INVALID_FILE_ATTRIBUTES) {
        /* no seal — already plaintext (dev) */
        return TRUE;
    }

    HANDLE h = CreateFileW(payload, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    if (sz.QuadPart < (LONGLONG)sizeof(PnmSealHdr) || sz.QuadPart > 512ll * 1024 * 1024) {
        CloseHandle(h);
        return FALSE;
    }
    BYTE* file = static_cast<BYTE*>(malloc(static_cast<size_t>(sz.QuadPart)));
    if (!file) { CloseHandle(h); return FALSE; }
    DWORD rd = 0;
    ReadFile(h, file, static_cast<DWORD>(sz.QuadPart), &rd, nullptr);
    CloseHandle(h);

    auto* hdr = reinterpret_cast<PnmSealHdr*>(file);
    if (memcmp(hdr->magic, "PNM2", 4) != 0 || hdr->version != 1) {
        free(file);
        return FALSE;
    }
    if (sizeof(PnmSealHdr) + hdr->ctLen != (uint64_t)rd) {
        free(file);
        return FALSE;
    }
    const uint32_t flags = hdr->flags;
    BYTE nonce[12], tag[16];
    memcpy(nonce, hdr->nonce, 12);
    memcpy(tag, hdr->tag, 16);
    const uint64_t ctLen = hdr->ctLen;

    BYTE* plain = nullptr;
    ULONG plainLen = 0;
    if (!aes_gcm_decrypt(nonce, tag, file + sizeof(PnmSealHdr),
                         static_cast<ULONG>(ctLen), &plain, &plainLen)) {
        free(file);
        return FALSE;
    }
    free(file);

    if (flags & 1) {
        /* gzip not supported in native path */
        SecureZeroMemory(plain, plainLen);
        free(plain);
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }

    wchar_t resDir[MAX_PATH];
    swprintf_s(resDir, L"%s\\resources", appDir);
    BOOL ok = unpack_bundle(plain, plainLen, resDir);
    SecureZeroMemory(plain, plainLen);
    free(plain);
    return ok;
}

void PnmSealWipeSession(const wchar_t* appDir) {
    wchar_t asar[MAX_PATH], app[MAX_PATH];
    swprintf_s(asar, L"%s\\resources\\app.asar", appDir);
    swprintf_s(app, L"%s\\resources\\app", appDir);
    if (GetFileAttributesW(asar) != INVALID_FILE_ATTRIBUTES) {
        /* overwrite then delete */
        HANDLE h = CreateFileW(asar, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            GetFileSizeEx(h, &sz);
            BYTE z = 0;
            for (LONGLONG i = 0; i < sz.QuadPart && i < 64 * 1024; ++i)
                WriteFile(h, &z, 1, nullptr, nullptr);
            CloseHandle(h);
            DeleteFileW(asar);
        }
    }
    /* recursive delete app\ */
    wchar_t cmd[MAX_PATH * 2];
    swprintf_s(cmd, L"cmd.exe /c rmdir /s /q \"%s\"", app);
    STARTUPINFOW si = { sizeof(si) };
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

void PnmSealKeyToEnvHex(wchar_t outHex[65]) {
    static const wchar_t* hexd = L"0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i) {
        outHex[i * 2]     = hexd[PNM_SEAL_KEY[i] >> 4];
        outHex[i * 2 + 1] = hexd[PNM_SEAL_KEY[i] & 0xF];
    }
    outHex[64] = 0;
}
