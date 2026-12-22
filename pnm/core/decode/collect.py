"""Decode sofront collect.php body: d=<multi base64> → JSON."""
from __future__ import annotations

import base64
import json
import re
import urllib.parse


def _b64_decode(data: bytes | str) -> bytes:
    if isinstance(data, str):
        data = data.encode("ascii", "ignore")
    data = re.sub(rb"[^A-Za-z0-9+/=]", b"", data)
    if not data:
        return b""
    pad = b"=" * ((4 - len(data) % 4) % 4)
    return base64.b64decode(data + pad, validate=False)


def unwrap_base64_layers(data: bytes | str, max_layers: int = 8) -> tuple[bytes, int]:
    """Повторный base64, пока получается. Возвращает (bytes, layers)."""
    cur: bytes
    if isinstance(data, str):
        cur = data.strip().encode("ascii", "ignore")
    else:
        cur = data.strip()
    layers = 0
    for _ in range(max_layers):
        # похоже на base64?
        sample = cur[:120].decode("ascii", "ignore")
        if not sample or not re.fullmatch(r"[A-Za-z0-9+/=\s]+", sample):
            break
        try:
            nxt = _b64_decode(cur)
        except Exception:
            break
        if not nxt or nxt == cur:
            break
        # если после decode снова ascii-base64 или json/text — принимаем
        layers += 1
        cur = nxt
        try:
            t = cur.decode("utf-8")
        except UnicodeDecodeError:
            break
        if t[:1] in "{[":
            break
        if not re.fullmatch(r"[A-Za-z0-9+/=\s]+", t[:200] or "x"):
            # обычный текст — стоп
            break
        # иначе ещё слой
        cur = t.encode("ascii", "ignore")
    return cur, layers


def decode_collect_form(body: str | bytes) -> dict:
    """
    application/x-www-form-urlencoded с полем d= (и опционально r=).
    Возвращает {ok, layers, fields, json|text, error}.
    """
    if isinstance(body, bytes):
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            text = body.decode("latin-1", "replace")
    else:
        text = body

    # если целиком HTTP — вытащим тело
    if "\r\n\r\n" in text:
        text = text.split("\r\n\r\n", 1)[1]
    elif "\n\n" in text and text.lstrip().startswith(("POST ", "GET ", "HTTP/")):
        text = text.split("\n\n", 1)[1]

    text = text.strip()
    out: dict = {"ok": False, "layers": 0, "fields": {}, "json": None, "text": "", "error": ""}

    # form parse
    fields: dict[str, str] = {}
    if "=" in text and not text.lstrip().startswith("{"):
        qs = urllib.parse.parse_qs(text, keep_blank_values=True)
        fields = {k: (v[0] if v else "") for k, v in qs.items()}
    out["fields"] = {k: (v[:80] + "…" if len(v) > 80 else v) for k, v in fields.items()}

    payload = fields.get("d") or fields.get("data") or text
    if not payload:
        out["error"] = "нет поля d="
        return out

    raw, layers = unwrap_base64_layers(payload)
    out["layers"] = layers
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        out["text"] = raw.hex()
        out["error"] = "не utf-8 после base64"
        return out

    out["text"] = decoded
    try:
        out["json"] = json.loads(decoded)
        out["ok"] = True
    except json.JSONDecodeError:
        out["ok"] = True  # текст тоже ок
    return out


def encode_collect_form(
    obj,
    *,
    layers: int = 3,
    extra_fields: dict | None = None,
) -> str:
    """JSON/text → d=<base64×layers>&r=0 (как шлёт Unity на collect.php)."""
    if isinstance(obj, (dict, list)):
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    elif isinstance(obj, bytes):
        raw = obj
    else:
        raw = str(obj).encode("utf-8")
    cur = raw
    for _ in range(max(1, int(layers))):
        cur = base64.b64encode(cur)
    d = cur.decode("ascii")
    fields = {"d": d, "r": "0"}
    if extra_fields:
        for k, v in extra_fields.items():
            if k == "d":
                continue
            fields[str(k)] = str(v)
    return urllib.parse.urlencode(fields)


def replace_all_strings(obj, new_value: str):
    """Рекурсивно заменить все str-значения (ключи словаря не трогаем)."""
    if isinstance(obj, dict):
        return {k: replace_all_strings(v, new_value) for k, v in obj.items()}
    if isinstance(obj, list):
        return [replace_all_strings(v, new_value) for v in obj]
    if isinstance(obj, str):
        return new_value
    return obj


def collect_replace_strings_to_form(
    body: str | bytes,
    new_string: str,
    *,
    layers: int | None = None,
) -> dict:
    """
    Decode collect d= → заменить все строки → снова form d=&r=.
    Возвращает {ok, form, layers, json, error}.
    """
    dec = decode_collect_form(body)
    if not dec.get("ok") and not dec.get("json"):
        return {"ok": False, "form": "", "layers": 0, "json": None, "error": dec.get("error") or "decode fail"}
    data = dec.get("json")
    if data is None:
        return {"ok": False, "form": "", "layers": dec.get("layers") or 0, "json": None,
                "error": "внутри d= не JSON — нельзя массово заменить строки"}
    new_obj = replace_all_strings(data, new_string)
    use_layers = int(layers if layers is not None else (dec.get("layers") or 3))
    # на проводе обычно 3–4 слоя; если 0 (уже json) — упакуем хотя бы 3
    if use_layers < 1:
        use_layers = 3
    form = encode_collect_form(new_obj, layers=use_layers)
    return {"ok": True, "form": form, "layers": use_layers, "json": new_obj, "error": ""}


def format_collect_decode(body: str | bytes) -> str:
    r = decode_collect_form(body)
    lines = [f"<!-- collect decode: layers={r['layers']} ok={r['ok']} -->"]
    if r.get("fields"):
        meta = {k: v for k, v in r["fields"].items() if k != "d"}
        if meta:
            lines.append("fields: " + json.dumps(meta, ensure_ascii=False))
    if r.get("error") and not r.get("text"):
        lines.append("error: " + r["error"])
        return "\n".join(lines)
    if r.get("json") is not None:
        lines.append(json.dumps(r["json"], ensure_ascii=False, indent=2))
    else:
        lines.append(r.get("text") or "")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    data = sys.stdin.read()
    print(format_collect_decode(data))
