"""Detect / describe binary media in HTTP bodies (JPEG/PNG/GIF/WebP/BMP/ICO)."""
from __future__ import annotations

import struct
from typing import Any


def sniff_image(data: bytes) -> dict[str, Any] | None:
    """Вернуть {format, mime, ext, width, height, ...} или None."""
    if not data or len(data) < 8:
        return None
    if data.startswith(b"\xff\xd8\xff"):
        w, h = _jpeg_size(data)
        return {
            "format": "JPEG",
            "mime": "image/jpeg",
            "ext": ".jpg",
            "width": w,
            "height": h,
            "magic": "FF D8 FF (ÿØÿà в тексте = это не сломанный текст, а JPEG)",
        }
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        w = h = None
        if len(data) >= 24:
            w, h = struct.unpack(">II", data[16:24])
        return {
            "format": "PNG",
            "mime": "image/png",
            "ext": ".png",
            "width": w,
            "height": h,
            "magic": "89 50 4E 47",
        }
    if data[:6] in (b"GIF87a", b"GIF89a"):
        w = h = None
        if len(data) >= 10:
            w, h = struct.unpack("<HH", data[6:10])
        return {
            "format": "GIF",
            "mime": "image/gif",
            "ext": ".gif",
            "width": w,
            "height": h,
            "magic": data[:6].decode("ascii", "replace"),
        }
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
        w = h = None
        if len(data) >= 30 and data[12:16] == b"VP8 ":
            # lossy VP8
            w, h = struct.unpack("<HH", data[26:30])
            w &= 0x3FFF
            h &= 0x3FFF
        elif len(data) >= 25 and data[12:16] == b"VP8L":
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
        return {
            "format": "WebP",
            "mime": "image/webp",
            "ext": ".webp",
            "width": w,
            "height": h,
            "magic": "RIFF….WEBP",
        }
    if data.startswith(b"BM") and len(data) >= 26:
        w, h = struct.unpack("<ii", data[18:26])
        return {
            "format": "BMP",
            "mime": "image/bmp",
            "ext": ".bmp",
            "width": abs(w),
            "height": abs(h),
            "magic": "BM",
        }
    if data[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"):
        return {
            "format": "ICO",
            "mime": "image/x-icon",
            "ext": ".ico",
            "width": None,
            "height": None,
            "magic": "ICO",
        }
    return None


def _jpeg_size(data: bytes) -> tuple[int | None, int | None]:
    i = 2
    n = len(data)
    while i + 9 < n:
        if data[i] != 0xFF:
            i += 1
            continue
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = data[i]
        i += 1
        if marker in (0xD8, 0xD9):  # SOI/EOI
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        if i + 1 >= n:
            break
        seglen = struct.unpack(">H", data[i:i + 2])[0]
        if seglen < 2 or i + seglen > n:
            break
        # SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                      0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF) and seglen >= 7:
            h, w = struct.unpack(">HH", data[i + 3:i + 7])
            return w, h
        i += seglen
    return None, None


def looks_like_binary(data: bytes) -> bool:
    if not data:
        return False
    if sniff_image(data):
        return True
    sample = data[:512]
    if b"\x00" in sample:
        return True
    # много non-text байт
    bad = sum(1 for b in sample if b < 9 or (13 < b < 32) or b == 0x7F)
    return bad > max(8, len(sample) // 8)


def format_image_report(data: bytes, content_type: str = "") -> str:
    info = sniff_image(data)
    lines = ["<!-- binary image body (не текст) -->"]
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    if not info:
        lines.append(f"size: {len(data)} bytes")
        lines.append(f"head hex: {data[:16].hex(' ')}")
        lines.append("не удалось определить формат — смотри Hex / сохрани файл")
        return "\n".join(lines)
    wh = ""
    if info.get("width") and info.get("height"):
        wh = f"{info['width']}×{info['height']}"
    lines += [
        f"format:  {info['format']}  ({info['mime']})",
        f"size:    {len(data)} bytes" + (f"  {wh}" if wh else ""),
        f"magic:   {info.get('magic') or ''}",
        "",
        "Это картинка. В тексте «ÿØÿà» = начало JPEG (байты FF D8 FF E0).",
        "Кнопка «Открыть картинку» / режим Image — превью.",
        "",
        f"head hex: {data[:24].hex(' ')}",
    ]
    return "\n".join(lines)
