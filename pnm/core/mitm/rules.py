"""Правила перезаписи HTTP/WS-трафика для MITM.

Каждое правило: направление (request/response/both), host / path / method — матчинг,
действие (replace / regex / json / status / delay / drop / file).

Host: точное имя, суффикс домена (example.com → a.example.com), маска *.example.com,
либо re:regex. Path/query: подстрока или re:regex.
Применяются по очереди; delay/pass не блокируют следующие; rewrite/drop — первое совпадение.
"""
from __future__ import annotations

import gzip
import json
import re
import time
import zlib
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

try:
    import brotli as _brotli
except ImportError:  # optional
    _brotli = None

ACTIONS = (
    "pass", "replace", "regex", "json", "status", "delay", "drop", "file",
    "set-header", "remove-header", "add-query",
)
DIRECTIONS = ("response", "request", "both")

# Поля, которые читаем из rules.json (лишние ключи игнорируем)
_RULE_FIELDS = (
    "enable", "name", "direction", "host", "path", "query", "method", "action",
    "value", "pattern", "json_updates", "status", "reason", "delay_ms",
)


def header_value(headers, name: str) -> str:
    n = name.lower()
    for k, v in headers:
        if (k or "").lower() == n:
            return v or ""
    return ""


def dechunk_body(body: bytes) -> bytes:
    """Transfer-Encoding: chunked → raw body bytes (offline, no socket)."""
    if not body:
        return body
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        j = body.find(b"\r\n", i)
        if j < 0:
            return body if not out else bytes(out) + body[i:]
        size_line = body[i:j].split(b";", 1)[0].strip()
        try:
            sz = int(size_line, 16)
        except ValueError:
            return body if not out else bytes(out) + body[i:]
        i = j + 2
        if sz == 0:
            break
        if i + sz > n:
            out += body[i:]
            break
        out += body[i:i + sz]
        i += sz
        if i + 1 < n and body[i:i + 2] == b"\r\n":
            i += 2
    return bytes(out)


def _gzip_lenient(body: bytes) -> bytes | None:
    """Full gzip, or partial stream (truncated capture)."""
    try:
        return gzip.decompress(body)
    except Exception:
        pass
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(body)
        # flush whatever was valid even if stream incomplete
        try:
            out += dec.flush()
        except Exception:
            pass
        return out or None
    except Exception:
        return None


def decode_body(headers, body: bytes) -> tuple[bytes, str]:
    """Распаковка gzip/deflate/br (+ chunked). Возвращает (bytes, encoding или '')."""
    if not body:
        return body, ""
    te = header_value(headers, "transfer-encoding").lower()
    if "chunked" in te:
        body = dechunk_body(body)
    ce = header_value(headers, "content-encoding").lower()
    if "br" in ce or "brotli" in ce:
        if _brotli is not None:
            try:
                return _brotli.decompress(body), "br"
            except Exception:
                pass
        # без brotli оставляем как есть — rewrite может не сработать
        return body, ""
    if "gzip" in ce:
        got = _gzip_lenient(body)
        if got is not None:
            return got, "gzip"
    if "deflate" in ce:
        try:
            return zlib.decompress(body), "deflate"
        except Exception:
            try:
                return zlib.decompress(body, -zlib.MAX_WBITS), "deflate"
            except Exception:
                pass
    # magic gzip без заголовка
    if body.startswith(b"\x1f\x8b"):
        got = _gzip_lenient(body)
        if got is not None:
            return got, "gzip"
    return body, ""


def brotli_available() -> bool:
    return _brotli is not None


def _match(pattern: str, text: str) -> bool:
    """Подстрока или re:regex (для path / query)."""
    if not pattern:
        return True
    text = text or ""
    if pattern.startswith("re:"):
        try:
            return re.search(pattern[3:], text, re.S) is not None
        except re.error:
            return False
    return pattern.lower() in text.lower()


def _match_host(pattern: str, text: str) -> bool:
    """Матч хоста без «подстроки в любом месте» — иначе drop/rewrite цепляют лишнее.

    - пустой pattern → любой host
    - re:... → regex
    - *.example.com → example.com и любой поддомен
    - example.com → exact или *.example.com (суффикс домена)
    - contains:foo → старое поведение подстроки (явный opt-in)
    """
    if not pattern:
        return True
    host = (text or "").strip().lower().rstrip(".")
    raw = (pattern or "").strip()
    if not host:
        return False
    if raw.startswith("re:"):
        try:
            return re.search(raw[3:], host, re.I) is not None
        except re.error:
            return False
    if raw.lower().startswith("contains:"):
        return raw.split(":", 1)[1].lower() in host
    pat = raw.lower().rstrip(".")
    if pat.startswith("*."):
        suffix = pat[2:]
        return bool(suffix) and (host == suffix or host.endswith("." + suffix))
    return host == pat or host.endswith("." + pat)


def _decode_text(body: bytes) -> str | None:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


class Rule:
    def __init__(
        self,
        enable: bool = True,
        name: str = "",
        direction: str = "response",
        host: str = "",
        path: str = "",
        query: str = "",
        method: str = "",
        action: str = "replace",
        value: str = "",
        pattern: str = "",
        json_updates: dict | None = None,
        status: int = 200,
        reason: str = "OK",
        delay_ms: int = 0,
    ):
        self.enable = bool(enable)
        self.name = name or ""
        self.direction = direction if direction in DIRECTIONS else "response"
        self.host = host or ""
        self.path = path or ""
        self.query = query or ""
        self.method = method or ""
        self.action = action if action in ACTIONS else "replace"
        self.value = value or ""
        self.pattern = pattern or ""
        self.json_updates = dict(json_updates or {})
        self.status = int(status or 200)
        self.reason = reason or ""
        self.delay_ms = int(delay_ms or 0)
        # runtime (не в to_dict)
        self.hits = 0
        self.last_result = ""
        self.last_preview = ""

    # ── persistence ────────────────────────────────────────────────────
    def to_dict(self) -> dict:
        return {
            "enable": self.enable,
            "name": self.name,
            "direction": self.direction,
            "host": self.host,
            "path": self.path,
            "query": self.query,
            "method": self.method,
            "action": self.action,
            "value": self.value,
            "pattern": self.pattern,
            "json_updates": self.json_updates,
            "status": self.status,
            "reason": self.reason,
            "delay_ms": self.delay_ms,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        if not isinstance(d, dict):
            return cls()
        kwargs = {}
        for k in _RULE_FIELDS:
            if k not in d:
                continue
            kwargs[k] = d[k]
        # json_updates: строка / число / мусор → всегда dict
        ju = kwargs.get("json_updates")
        if isinstance(ju, str):
            try:
                ju = json.loads(ju) if ju.strip() else {}
            except json.JSONDecodeError:
                ju = {}
        if not isinstance(ju, dict):
            ju = {}
        kwargs["json_updates"] = ju
        # status / delay_ms из формы иногда приходят строкой
        for num_key in ("status", "delay_ms"):
            if num_key in kwargs:
                try:
                    kwargs[num_key] = int(kwargs[num_key])
                except (TypeError, ValueError):
                    kwargs.pop(num_key, None)
        try:
            return cls(**kwargs)
        except TypeError:
            return cls()

    def record_hit(self, result: str, preview: str = ""):
        self.hits += 1
        self.last_result = result or ""
        if preview:
            self.last_preview = preview[:200]

    def reset_hits(self):
        self.hits = 0
        self.last_result = ""
        self.last_preview = ""

    # ── matching ───────────────────────────────────────────────────────
    def matches(self, direction: str, host: str, path: str, method: str,
                alt_hosts: list[str] | None = None) -> bool:
        if not self.enable:
            return False
        if self.direction != "both" and self.direction != direction:
            return False
        if self.host:
            candidates = [host or ""]
            if alt_hosts:
                candidates.extend(h for h in alt_hosts if h)
            extra = []
            for h in candidates:
                if ":" in h and not h.startswith("["):
                    extra.append(h.rsplit(":", 1)[0])
            candidates.extend(extra)
            if not any(_match_host(self.host, h) for h in candidates if h):
                return False
        # path может быть "/x.php?key=y" — режем на path + query
        raw_path = path or ""
        path_only, _, query_str = raw_path.partition("?")
        if self.path and not _match(self.path, path_only):
            return False
        if self.query and not _match(self.query, query_str):
            return False
        if self.method and method and self.method.upper() != method.upper():
            return False
        return True

    def label(self) -> str:
        return self.name or self.action or "rule"

    def summary(self) -> str:
        if self.action == "json":
            return str(self.json_updates)[:120]
        if self.action == "regex":
            return f"{self.pattern[:60]} → {self.value[:60]}"
        if self.action == "status":
            return f"{self.reason} {self.status}"
        if self.action == "delay":
            return f"{self.delay_ms} ms"
        if self.action == "drop":
            return "drop"
        if self.action == "set-header":
            return f"{self.pattern or self.value.split(':', 1)[0][:40]} = {(self.value or '')[:80]}"
        if self.action == "remove-header":
            return f"−{self.pattern or self.value}"
        if self.action == "add-query":
            return f"?{self.pattern or ''}={(self.value or '')[:60]}"
        return self.value[:160]

    # ── apply ──────────────────────────────────────────────────────────
    def apply(self, msg) -> str:
        """Возвращает 'pass' | 'changed' | 'drop'."""
        if self.delay_ms > 0 and self.action != "delay":
            time.sleep(self.delay_ms / 1000.0)
        if self.action == "pass":
            return "pass"
        if self.action == "delay":
            if self.delay_ms > 0:
                time.sleep(self.delay_ms / 1000.0)
            return "pass"
        if self.action == "drop":
            return "drop"
        if self.action == "status":
            try:
                msg.status_code = int(self.status)
            except (TypeError, ValueError):
                msg.status_code = 200
            msg.reason = self.reason or "OK"
            return "changed"

        if self.action == "file":
            try:
                data = Path(self.value).expanduser().read_bytes()
            except OSError:
                return "pass"
            msg.body = data
            msg.remove_header("Content-Encoding")
            msg.remove_header("Content-Length")
            return "changed"

        if self.action == "set-header":
            name = (self.pattern or "").strip()
            val = self.value or ""
            if not name and ":" in val:
                name, _, val = val.partition(":")
                name, val = name.strip(), val.strip()
            if name:
                msg.set_header(name, val)
                return "changed"
            return "pass"

        if self.action == "remove-header":
            name = (self.pattern or self.value or "").strip()
            if name:
                msg.remove_header(name)
                return "changed"
            return "pass"

        if self.action == "add-query":
            if not msg.is_request:
                return "pass"
            pname = (self.pattern or "").strip()
            pval = self.value or ""
            if not pname and "=" in pval:
                pname, _, pval = pval.partition("=")
                pname, pval = pname.strip(), pval.strip()
            if not pname:
                return "pass"
            path = msg.path or "/"
            base, _, qs = path.partition("?")
            params = list(parse_qsl(qs, keep_blank_values=True))
            params.append((pname, pval))
            new_qs = urlencode(params)
            msg.path = f"{base}?{new_qs}" if new_qs else base
            return "changed"

        if self.action in ("replace", "regex", "json"):
            decoded, enc = decode_body(msg.headers, msg.body)
            # если br, а brotli нет — не портим тело replace'ом поверх сжатого
            ce = header_value(msg.headers, "content-encoding").lower()
            if ("br" in ce or "brotli" in ce) and not enc and _brotli is None:
                return "pass"
            text = _decode_text(decoded) if enc or self._expects_text() else None
            if self.action == "replace":
                # не портим тело, если сжатие заявлено, но не снялось
                if ce and not enc:
                    return "pass"
                msg.body = self.value.encode("utf-8")
            elif self.action == "regex":
                if text is None:
                    return "pass"
                try:
                    new = re.sub(self.pattern, self.value, text, flags=re.S)
                except re.error:
                    return "pass"
                msg.body = new.encode("utf-8")
            else:  # json
                if text is None:
                    return "pass"
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    return "pass"
                try:
                    self._apply_json_paths(obj)
                except Exception:
                    return "pass"
                msg.body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            msg.remove_header("Content-Encoding")
            msg.remove_header("Content-Length")
            return "changed"
        return "pass"

    def apply_text_bytes(self, data: bytes) -> tuple[str, bytes]:
        """Rewrite текстового WS/payload без HTTP-заголовков. (result, new_bytes)."""
        if self.action == "pass":
            return "pass", data
        if self.action == "delay":
            if self.delay_ms > 0:
                time.sleep(self.delay_ms / 1000.0)
            return "pass", data
        if self.action == "drop":
            return "drop", data
        if self.action == "status":
            return "pass", data  # нет статус-строки у WS frame
        if self.delay_ms > 0:
            time.sleep(self.delay_ms / 1000.0)

        if self.action == "file":
            try:
                return "changed", Path(self.value).expanduser().read_bytes()
            except OSError:
                return "pass", data
        if self.action in ("set-header", "remove-header", "add-query"):
            return "pass", data

        text = _decode_text(data)
        if self.action == "replace":
            return "changed", self.value.encode("utf-8")
        if self.action == "regex":
            if text is None:
                return "pass", data
            try:
                new = re.sub(self.pattern, self.value, text, flags=re.S)
            except re.error:
                return "pass", data
            return "changed", new.encode("utf-8")
        if self.action == "json":
            if text is None:
                return "pass", data
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                return "pass", data
            try:
                self._apply_json_paths(obj)
            except Exception:
                return "pass", data
            return "changed", json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return "pass", data

    def _expects_text(self) -> bool:
        return True

    def _apply_json_paths(self, obj):
        for dot, val in (self.json_updates or {}).items():
            cur = obj
            parts = str(dot).split(".")
            for p in parts[:-1]:
                if isinstance(cur, dict):
                    nxt = cur.get(p)
                    if not isinstance(nxt, (dict, list)):
                        nxt = {}
                        cur[p] = nxt
                    cur = nxt
                elif isinstance(cur, list):
                    try:
                        cur = cur[int(p)]
                    except (ValueError, IndexError):
                        return
                else:
                    return
            if isinstance(cur, dict):
                cur[parts[-1]] = val
            elif isinstance(cur, list):
                try:
                    cur[int(parts[-1])] = val
                except (ValueError, IndexError):
                    pass


class RuleEngine:
    def __init__(self, path: Path | None = None):
        self.rules: list[Rule] = []
        self.path = Path(path) if path else None
        try:
            self.load()
        except Exception:
            # битый файл — не падаем при старте, оставляем пустой список
            self.rules = []

    def enabled(self) -> list[Rule]:
        return [r for r in self.rules if r.enable]

    def save(self):
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps([r.to_dict() for r in self.rules], ensure_ascii=False, indent=2)
            # Windows-friendly atomic write
            tmp = self.path.with_name(self.path.name + ".tmp")
            bak = self.path.with_suffix(".json.bak")
            tmp.write_text(payload, encoding="utf-8")
            if self.path.exists():
                try:
                    if bak.exists():
                        bak.unlink()
                    self.path.replace(bak)
                except OSError:
                    pass
            try:
                tmp.replace(self.path)
            except OSError:
                # fallback: direct overwrite
                self.path.write_text(payload, encoding="utf-8")
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            disk = self.path.read_text(encoding="utf-8")
            got = json.loads(disk)
            if not isinstance(got, list) or len(got) != len(self.rules):
                raise RuntimeError(
                    f"проверка записи: на диске {len(got) if isinstance(got, list) else '?'} "
                    f"правил, в памяти {len(self.rules)}"
                )
        except OSError as e:
            raise RuntimeError(f"не удалось сохранить {self.path}: {e}") from e

    def load(self):
        if not self.path or not self.path.exists():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise RuntimeError(f"{self.path} не список JSON")
        self.rules = [Rule.from_dict(d) for d in data if isinstance(d, dict)]

    def reset_hits(self):
        for r in self.rules:
            r.reset_hits()
