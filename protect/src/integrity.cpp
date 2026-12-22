/*
 * On-disk SHA-256 integrity against protect-integrity.json.
 * Minimal parser — no JSON library (files map only).
 */

#include "pnm_protect.h"

#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "bcrypt.lib")

static BOOL sha256_file(const wchar_t* path, char outHex[65]) {
    outHex[0] = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    UCHAR digest[32] = {};
    BOOL ok = FALSE;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        goto done;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) < 0)
        goto done;

    BYTE buf[1 << 16];
    DWORD rd = 0;
    for (;;) {
        if (!ReadFile(h, buf, sizeof(buf), &rd, nullptr)) goto done;
        if (rd == 0) break;
        if (BCryptHashData(hash, buf, rd, 0) < 0) goto done;
    }
    if (BCryptFinishHash(hash, digest, 32, 0) < 0) goto done;

    static const char* hexd = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        outHex[i * 2]     = hexd[digest[i] >> 4];
        outHex[i * 2 + 1] = hexd[digest[i] & 0xF];
    }
    outHex[64] = 0;
    ok = TRUE;

done:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    return ok;
}

static BOOL read_all_utf8(const wchar_t* path, char** out, DWORD* outLen) {
    *out = nullptr;
    *outLen = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 4 * 1024 * 1024) {
        CloseHandle(h);
        return FALSE;
    }
    char* buf = static_cast<char*>(malloc(static_cast<size_t>(sz.QuadPart) + 1));
    if (!buf) { CloseHandle(h); return FALSE; }
    DWORD rd = 0;
    if (!ReadFile(h, buf, static_cast<DWORD>(sz.QuadPart), &rd, nullptr)) {
        free(buf);
        CloseHandle(h);
        return FALSE;
    }
    CloseHandle(h);
    buf[rd] = 0;
    *out = buf;
    *outLen = rd;
    return TRUE;
}

static void join_path(const wchar_t* root, const char* relUtf8, wchar_t out[MAX_PATH]) {
    wchar_t rel[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, relUtf8, -1, rel, MAX_PATH);
    for (wchar_t* p = rel; *p; ++p)
        if (*p == L'/') *p = L'\\';
    wcsncpy_s(out, MAX_PATH, root, _TRUNCATE);
    size_t n = wcslen(out);
    if (n && out[n - 1] != L'\\') wcscat_s(out, L"\\");
    wcscat_s(out, rel);
}

/*
 * Very small extractor: find "files" object, then "relpath": "64hex" pairs.
 * Accepts only lowercase/uppercase hex hashes of length 64.
 */
BOOL PnmVerifyIntegrityManifest(const wchar_t* manifestPath, char failPath[MAX_PATH]) {
    if (failPath) failPath[0] = 0;
    if (!manifestPath) return FALSE;

    char* json = nullptr;
    DWORD jlen = 0;
    if (!read_all_utf8(manifestPath, &json, &jlen)) return FALSE;

    /* Root = directory of manifest */
    wchar_t root[MAX_PATH];
    wcsncpy_s(root, manifestPath, _TRUNCATE);
    wchar_t* slash = wcsrchr(root, L'\\');
    if (slash) *slash = 0;
    else wcscpy_s(root, L".");

    const char* files = strstr(json, "\"files\"");
    if (!files) { free(json); return FALSE; }
    const char* brace = strchr(files, '{');
    if (!brace) { free(json); return FALSE; }

    const char* p = brace + 1;
    BOOL any = FALSE;
    while (*p && *p != '}') {
        while (*p && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t' || *p == ',')) ++p;
        if (*p == '}') break;
        if (*p != '"') { free(json); return FALSE; }
        ++p;
        char rel[512];
        size_t ri = 0;
        while (*p && *p != '"' && ri + 1 < sizeof(rel)) rel[ri++] = *p++;
        rel[ri] = 0;
        if (*p != '"') { free(json); return FALSE; }
        ++p;
        while (*p && *p != '"') ++p;
        if (*p != '"') { free(json); return FALSE; }
        ++p;
        char expect[65];
        size_t hi = 0;
        while (*p && *p != '"' && hi < 64) {
            char c = *p++;
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
            expect[hi++] = c;
        }
        expect[hi] = 0;
        if (*p == '"') ++p;
        if (hi != 64) { free(json); return FALSE; }

        wchar_t full[MAX_PATH];
        join_path(root, rel, full);
        char got[65];
        if (!sha256_file(full, got) || _stricmp(got, expect) != 0) {
            if (failPath) {
                WideCharToMultiByte(CP_UTF8, 0, full, -1, failPath, MAX_PATH, nullptr, nullptr);
            }
            free(json);
            return FALSE;
        }
        any = TRUE;
    }

    free(json);
    return any;
}

uint32_t PnmIntegrityThreat(const wchar_t* manifestPath) {
    char fail[MAX_PATH] = {};
    if (!manifestPath) return PNM_THREAT_INTEGRITY;
    if (!PnmVerifyIntegrityManifest(manifestPath, fail))
        return PNM_THREAT_INTEGRITY;
    return 0;
}
