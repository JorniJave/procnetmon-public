"""Heuristic probe for opaque HTTP bodies (compress / encode / XOR / structure).

Не «взлом всех шифров» — без ключа AES/ChaCha не расшифровать.
Зато: сжатие, base64/hex, protobuf-ish, XOR-1byte, энтропия, известные magic.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
import struct
import zlib
from typing import Any

from pnm.core.decode.media import sniff_image, format_image_report


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    e = 0.0
    for c in freq:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def _try_zlib(data: bytes) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    for name, wbits in (
        ("zlib", 15),
        ("gzip", 31),
        ("raw-deflate", -15),
        ("zlib-auto", 47),
    ):
        try:
            raw = zlib.decompress(data, wbits)
            if raw and raw != data:
                out.append((name, raw))
        except Exception:
            pass
    # иногда zlib после skip 2–4 байт заголовка
    for skip in (1, 2, 4, 8, 16):
        if len(data) <= skip + 8:
            break
        try:
            raw = zlib.decompress(data[skip:], -15)
            if raw and len(raw) > 4:
                out.append((f"raw-deflate@+{skip}", raw))
                break
        except Exception:
            pass
    return out


def _try_brotli(data: bytes) -> list[tuple[str, bytes]]:
    try:
        import brotli  # type: ignore
    except Exception:
        return []
    try:
        raw = brotli.decompress(data)
        return [("brotli", raw)] if raw else []
    except Exception:
        return []


def _try_base64(data: bytes) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return out
    if len(text) < 8 or not re.fullmatch(r"[A-Za-z0-9+/_=-]+", text.replace("\n", "").replace(" ", "")):
        return out
    compact = re.sub(r"\s+", "", text)
    for label, s in (
        ("b64", compact),
        ("b64url", compact.replace("-", "+").replace("_", "/")),
    ):
        pad = "=" * ((4 - len(s) % 4) % 4)
        try:
            raw = base64.b64decode(s + pad, validate=False)
            if raw and len(raw) >= 4:
                out.append((label, raw))
        except Exception:
            pass
    return out


def _try_hex(data: bytes) -> list[tuple[str, bytes]]:
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return []
    compact = re.sub(r"[\s:]", "", text)
    if len(compact) < 8 or len(compact) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", compact):
        return []
    try:
        return [("hex", binascii.unhexlify(compact))]
    except Exception:
        return []


def _xor_key_repeat(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    kl = len(key)
    return bytes(b ^ key[i % kl] for i, b in enumerate(data))


def _best_single_byte_xor(data: bytes, limit: int = 4096) -> tuple[int, float, bytes] | None:
    sample = data[:limit]
    best = None
    for k in range(256):
        x = bytes(b ^ k for b in sample)
        score = _printable_ratio(x)
        # бонус за JSON/HTML/текст
        if x[:1] in (b"{", b"[", b"<") or x.lstrip()[:4].lower() in (b"http", b"<?xm"):
            score += 0.15
        if best is None or score > best[1]:
            best = (k, score, x)
    if best and best[1] >= 0.85:
        # полное тело
        full = bytes(b ^ best[0] for b in data)
        return best[0], best[1], full
    return None


def _looks_protobuf(data: bytes) -> bool:
    """Грубый эвристический protobuf wire format."""
    if len(data) < 2:
        return False
    i = 0
    fields = 0
    while i < min(len(data), 256) and fields < 8:
        # key = (field<<3)|wire
        key, ni = _read_varint(data, i)
        if ni is None:
            break
        i = ni
        wire = key & 7
        field = key >> 3
        if field == 0 or field > 2_000_000:
            return False
        if wire == 0:  # varint
            _, ni = _read_varint(data, i)
            if ni is None:
                return False
            i = ni
        elif wire == 1:  # 64-bit
            if i + 8 > len(data):
                return False
            i += 8
        elif wire == 2:  # len-delimited
            ln, ni = _read_varint(data, i)
            if ni is None or ln < 0 or ni + ln > len(data):
                return False
            i = ni + ln
        elif wire == 5:  # 32-bit
            if i + 4 > len(data):
                return False
            i += 4
        else:
            return False
        fields += 1
    return fields >= 2


def _read_varint(data: bytes, i: int) -> tuple[int, int | None]:
    val = 0
    shift = 0
    while i < len(data) and shift < 64:
        b = data[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, i
        shift += 7
    return 0, None


def _magic_hits(data: bytes) -> list[str]:
    hits = []
    if data.startswith(b"\x1f\x8b"):
        hits.append("gzip-magic")
    if data[:2] == b"\x78\x9c" or data[:2] == b"\x78\x01" or data[:2] == b"\x78\xda":
        hits.append("zlib-magic")
    if data.startswith(b"PK\x03\x04"):
        hits.append("zip")
    if data.startswith(b"\x00\x00\x00") and len(data) > 8:
        hits.append("possible-length-prefix")
    if data.startswith(b"BZ"):
        hits.append("bzip2?")
    if data[:4] == b"\x28\xb5\x2f\xfd":
        hits.append("zstd")
    if data[:4] == b"\x04\x22\x4d\x18":
        hits.append("lz4-frame")
    img = sniff_image(data)
    if img:
        hits.append(f"image:{img['format']}")
    if _looks_protobuf(data):
        hits.append("protobuf-like")
    # Unity / msgpack rough
    if data[:1] in (b"\x82", b"\x83", b"\x84", b"\xde", b"\xdf") and len(data) > 3:
        hits.append("msgpack-like?")
    return hits


def _preview_bytes(data: bytes, n: int = 96) -> str:
    chunk = data[:n]
    hexpart = chunk.hex(" ")
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return f"hex: {hexpart}\nascii: {asc}"


def _summarize_decoded(label: str, raw: bytes) -> str:
    lines = [f"  → {label}: {len(raw)} bytes  entropy={shannon_entropy(raw):.2f}  printable={_printable_ratio(raw):.0%}"]
    img = sniff_image(raw)
    if img:
        lines.append(f"    IMAGE {img['format']} {img.get('width')}x{img.get('height')}")
        return "\n".join(lines)
    try:
        t = raw.decode("utf-8")
        if _printable_ratio(raw) > 0.9:
            show = t if len(t) <= 400 else t[:400] + "…"
            lines.append("    utf-8:")
            for ln in show.splitlines()[:20]:
                lines.append(f"      {ln}")
            return "\n".join(lines)
    except UnicodeDecodeError:
        pass
    lines.append("    " + _preview_bytes(raw, 64).replace("\n", "\n    "))
    return "\n".join(lines)


def probe_blob(data: bytes, content_type: str = "", server: str = "") -> str:
    """Человекочитаемый отчёт по бинарному/непрозрачному телу."""
    if not data:
        return "(empty)"

    # если это картинка — отдельный отчёт
    if sniff_image(data):
        return format_image_report(data, content_type)

    ent = shannon_entropy(data)
    pr = _printable_ratio(data)
    lines: list[str] = [
        "<!-- binary / opaque probe (не «все шифры», а эвристики) -->",
        f"size:       {len(data)} bytes",
        f"entropy:    {ent:.3f} / 8.0"
        + ("  ← похоже на шифр/сжатие/random" if ent >= 7.2 else
           "  ← средне" if ent >= 5.5 else
           "  ← низкая, возможно структурированные данные / XOR-слабо"),
        f"printable:  {pr:.0%}",
    ]
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    if server:
        lines.append(f"Server:     {server}")

    mag = _magic_hits(data)
    if mag:
        lines.append("magic/hint: " + ", ".join(mag))

    lines.append("")
    lines.append(_preview_bytes(data, 80))
    lines.append("")
    lines.append("=== попытки распаковки / декодирования ===")

    hits: list[tuple[str, bytes]] = []
    hits.extend(_try_zlib(data))
    hits.extend(_try_brotli(data))
    hits.extend(_try_base64(data))
    hits.extend(_try_hex(data))

    # повторная распаковка после base64/hex
    more: list[tuple[str, bytes]] = []
    for lab, raw in hits[:6]:
        for lab2, raw2 in _try_zlib(raw) + _try_brotli(raw):
            more.append((f"{lab}+{lab2}", raw2))
        img = sniff_image(raw)
        if img:
            more.append((f"{lab}+image:{img['format']}", raw))
    hits.extend(more)

    if hits:
        seen = set()
        for lab, raw in hits:
            key = (lab, len(raw), raw[:16])
            if key in seen:
                continue
            seen.add(key)
            lines.append(_summarize_decoded(lab, raw))
    else:
        lines.append("  (zlib/gzip/brotli/base64/hex — мимо)")

    xor = _best_single_byte_xor(data)
    lines.append("")
    lines.append("=== XOR single-byte ===")
    if xor:
        k, score, full = xor
        lines.append(f"  лучший ключ: 0x{k:02x} ('{chr(k) if 32 <= k < 127 else '?'}')  score={score:.0%}")
        lines.append(_summarize_decoded(f"xor-0x{k:02x}", full))
    else:
        lines.append("  нет ключа с высокой долей printable (≥85%)")

    # частые короткие ключи (игра/лаб)
    lines.append("")
    lines.append("=== XOR repeating key (короткие кандидаты) ===")
    cand_keys = [
        b"key", b"KEY", b"secret", b"password", b"bgtp", b"sofront",
        b"eclipse", b"Eclipse", b"unity", b"Unity", b"123456",
        b"\x00\x00\x00\x00", b"\xff\xff\xff\xff",
    ]
    shown = 0
    for key in cand_keys:
        x = _xor_key_repeat(data, key)
        if x == data:
            continue
        score = _printable_ratio(x)
        if score >= 0.75 or x.lstrip()[:1] in (b"{", b"[", b"<"):
            lines.append(_summarize_decoded(f"xor-key={key!r}", x))
            shown += 1
        if shown >= 5:
            break
    if shown == 0:
        lines.append("  ничего читаемого на известных коротких ключах")

    lines.append("")
    lines.append("=== вывод ===")
    if ent >= 7.5 and not hits and not xor:
        lines.append(
            "Высокая энтропия, распаковка не сработала → скорее всего\n"
            "симметричное шифрование (AES/ChaCha/custom) с ключом из клиента.\n"
            "Без ключа/IV из exe или предыдущего handshake «дешифровать всё» нельзя.\n"
            "Дальше: Frida/dnSpy/IL2CPP dump ключа, или правило MITM на уже\n"
            "расшифрованном слое (если игра шлёт plaintext после своего crypto)."
        )
    elif hits:
        lines.append("Есть удачные слои выше — смотри блоки «→ …».")
    elif xor:
        lines.append("Похоже на простой XOR — проверь результат выше.")
    else:
        lines.append(
            "Структура неясна. Смотри Hex. Если Server: bgtp — свой бинарный\n"
            "протокол; нужны сигнатуры из клиента."
        )

    # u32 length prefix guess
    if len(data) >= 8:
        for endian, fmt in (("be", ">I"), ("le", "<I")):
            (ln,) = struct.unpack(fmt, data[:4])
            if ln == len(data) - 4:
                lines.append(f"hint: u32{endian} length-prefix = {ln} (весь payload после 4 байт)")
            elif 0 < ln < len(data) - 4:
                lines.append(f"hint: u32{endian} maybe frame len={ln} (остаток {len(data)-4-ln})")

    return "\n".join(lines)


def auto_should_probe(data: bytes, content_type: str = "") -> bool:
    ct = (content_type or "").lower()
    if "octet-stream" in ct or "protobuf" in ct or "msgpack" in ct or "grpc" in ct:
        return True
    if sniff_image(data):
        return False
    if not data:
        return False
    if _printable_ratio(data) < 0.75:
        return True
    if shannon_entropy(data) >= 6.5 and len(data) >= 32:
        return True
    return False
