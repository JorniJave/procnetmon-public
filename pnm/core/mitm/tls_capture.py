"""TLS handshake peer-cert capture + SSLKEYLOG helpers for Wireshark decrypt.

Important: a server certificate alone does NOT decrypt HTTPS (modern TLS uses ECDHE).
Wireshark decrypt needs NSS key log lines (CLIENT_RANDOM / CLIENT_HANDSHAKE_TRAFFIC_SECRET / …)
written via SSLKEYLOGFILE / ssl.SSLContext.keylog_filename — which MITM already does.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from pnm.core.mitm.proxy import sslkeylog_path

_lock = threading.Lock()
_peers: dict[str, dict[str, Any]] = {}  # fp_short -> meta


def peers_dir() -> Path:
    p = sslkeylog_path().parent / "peer_certs"
    try:
        p.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return p


def keylog_status() -> dict[str, Any]:
    path = sslkeylog_path()
    size = path.stat().st_size if path.is_file() else 0
    lines = 0
    sample = ""
    if size:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            rows = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
            lines = len(rows)
            sample = rows[-1][:120] if rows else ""
        except OSError:
            pass
    return {
        "path": str(path),
        "exists": path.is_file(),
        "bytes": size,
        "lines": lines,
        "sample": sample,
        "wireshark_hint": (
            f'Wireshark → Edit → Preferences → Protocols → TLS → '
            f'(Pre)-Master-Secret log filename =\n{path}'
        ),
        "cli_flag": f'-o tls.keylog_file:{path}',
    }


def parse_der_cert(der: bytes) -> dict[str, Any] | None:
    if not der or len(der) < 32:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None
    cn = ""
    try:
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            cn = str(attrs[0].value)
    except Exception:
        pass
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in ext.value:
            sans.append(str(name.value))
    except Exception:
        pass
    try:
        fp = hashlib.sha256(der).hexdigest()
    except Exception:
        fp = ""
    not_after = ""
    try:
        # cryptography ≥41: not_valid_after_utc
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        not_after = na.isoformat()
    except Exception:
        pass
    issuer = ""
    try:
        attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            issuer = str(attrs[0].value)
    except Exception:
        pass
    return {
        "cn": cn,
        "san": sans[:16],
        "fp": fp,
        "fp_short": fp[:16] if fp else "",
        "issuer": issuer,
        "not_after": not_after,
        "der_len": len(der),
    }


def save_peer_cert(
    der: bytes,
    *,
    host: str = "",
    source: str = "handshake",
    sni: str = "",
) -> dict[str, Any] | None:
    meta = parse_der_cert(der)
    if not meta:
        return None
    fp = meta["fp"]
    short = meta["fp_short"] or fp[:16] or hashlib.sha256(der).hexdigest()[:16]
    label = (sni or host or meta["cn"] or short).strip().rstrip(".")
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in label)[:80] or short
    folder = peers_dir()
    der_path = folder / f"{safe}_{short}.cer"
    pem_path = folder / f"{safe}_{short}.pem"
    try:
        if not der_path.is_file():
            der_path.write_bytes(der)
        if not pem_path.is_file():
            cert = x509.load_der_x509_certificate(der)
            pem_path.write_bytes(
                cert.public_bytes(serialization.Encoding.PEM)
            )
    except OSError:
        pass
    rec = {
        **meta,
        "host": host or sni or meta["cn"],
        "sni": sni or host,
        "source": source,
        "der_path": str(der_path),
        "pem_path": str(pem_path),
        "ts": time.time(),
    }
    with _lock:
        _peers[short] = rec
        # persist index
        try:
            idx = folder / "index.json"
            idx.write_text(json.dumps(list(_peers.values())[-200:], indent=2), encoding="utf-8")
        except OSError:
            pass
    return rec


def save_peer_from_ssl_sock(sock, *, host: str = "", sni: str = "") -> dict[str, Any] | None:
    try:
        der = sock.getpeercert(binary_form=True)
    except Exception:
        return None
    if not der:
        return None
    return save_peer_cert(der, host=host, sni=sni or host, source="mitm-upstream")


def note_from_dissect(rec: dict[str, Any]) -> dict[str, Any] | None:
    """If packet dissect found a TLS Certificate handshake, persist leaf DER."""
    der_hex = rec.get("cert_der_hex") or ""
    if not der_hex:
        return None
    try:
        der = bytes.fromhex(der_hex)
    except ValueError:
        return None
    return save_peer_cert(
        der,
        host=str(rec.get("host") or rec.get("sni") or ""),
        sni=str(rec.get("sni") or ""),
        source="pcap-handshake",
    )


def list_peer_certs(limit: int = 100) -> list[dict[str, Any]]:
    with _lock:
        rows = list(_peers.values())
    if not rows:
        # reload index if process restarted
        idx = peers_dir() / "index.json"
        if idx.is_file():
            try:
                rows = json.loads(idx.read_text(encoding="utf-8"))
                if isinstance(rows, list):
                    with _lock:
                        for r in rows:
                            fp = (r.get("fp_short") or "")[:16]
                            if fp:
                                _peers[fp] = r
            except Exception:
                rows = []
    rows.sort(key=lambda r: float(r.get("ts") or 0), reverse=True)
    return rows[: max(1, min(limit, 500))]


def ensure_keylog_header() -> Path:
    """Create sslkeys.log with NSS comment so Wireshark accepts the file early."""
    path = sslkeylog_path()
    try:
        if not path.is_file() or path.stat().st_size == 0:
            path.write_text(
                "# SSL/TLS secrets log file, generated by ProcNetMon\n"
                "# Format: https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format\n",
                encoding="utf-8",
            )
    except OSError:
        pass
    return path
