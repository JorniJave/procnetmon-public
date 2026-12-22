"""Optional user Python addons: request(flow) / response(flow) hooks."""
from __future__ import annotations

import importlib.util
import logging
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from pnm.app.deps import OUT_DIR

_log = logging.getLogger(__name__)
ADDON_TIMEOUT_S = float(__import__("os").environ.get("PNM_ADDON_TIMEOUT", "2.5"))
ADDONS_DIR = OUT_DIR / "addons"

HookFn = Callable[["AddonFlow"], None]


@dataclass
class AddonFlow:
    """Stable face for addon scripts (wraps live HttpMessage)."""

    message: Any
    direction: str
    host: str
    port: int
    ctx: dict[str, Any] = field(default_factory=dict)
    _drop: bool = False

    @property
    def is_request(self) -> bool:
        return bool(self.message.is_request)

    @property
    def method(self) -> str:
        return self.message.method

    @property
    def path(self) -> str:
        return self.message.path or str(self.ctx.get("path") or "")

    @property
    def status(self) -> int:
        return int(self.message.status_code or 0)

    @property
    def body(self) -> bytes:
        return bytes(self.message.body or b"")

    @body.setter
    def body(self, data: bytes) -> None:
        self.message.body = bytes(data or b"")

    def get_header(self, name: str) -> str:
        return self.message.get_header(name)

    def set_header(self, name: str, value: str) -> None:
        self.message.set_header(name, value)

    def remove_header(self, name: str) -> None:
        self.message.remove_header(name)

    def drop(self) -> None:
        self._drop = True


@dataclass
class LoadedAddon:
    name: str
    path: str
    request: HookFn | None = None
    response: HookFn | None = None
    load_error: str = ""


class AddonManager:
    def __init__(self, directory: Path | None = None):
        self.directory = Path(directory or ADDONS_DIR)
        self._lock = threading.Lock()
        self._addons: list[LoadedAddon] = []
        self._errors: list[str] = []
        self._loaded_at: float = 0.0

    def reload(self) -> dict:
        self.directory.mkdir(parents=True, exist_ok=True)
        loaded: list[LoadedAddon] = []
        errors: list[str] = []
        for path in sorted(self.directory.glob("*.py")):
            if path.name.startswith("_"):
                continue
            item = self._load_file(path)
            if item.load_error:
                errors.append(f"{path.name}: {item.load_error}")
            if item.request or item.response:
                loaded.append(item)
        with self._lock:
            self._addons = loaded
            self._errors = errors
            self._loaded_at = time.time()
        return self.status()

    def status(self) -> dict:
        with self._lock:
            return {
                "dir": str(self.directory),
                "loaded_at": self._loaded_at,
                "count": len(self._addons),
                "addons": [
                    {
                        "name": a.name,
                        "path": a.path,
                        "has_request": a.request is not None,
                        "has_response": a.response is not None,
                        "error": a.load_error,
                    }
                    for a in self._addons
                ],
                "errors": list(self._errors),
                "timeout_s": ADDON_TIMEOUT_S,
            }

    def _load_file(self, path: Path) -> LoadedAddon:
        mod_name = f"pnm_addon_{path.stem}"
        item = LoadedAddon(name=path.stem, path=str(path))
        try:
            spec = importlib.util.spec_from_file_location(mod_name, path)
            if not spec or not spec.loader:
                item.load_error = "spec failed"
                return item
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            req = getattr(mod, "request", None)
            res = getattr(mod, "response", None)
            if req is not None and not callable(req):
                item.load_error = "request is not callable"
                return item
            if res is not None and not callable(res):
                item.load_error = "response is not callable"
                return item
            item.request = req
            item.response = res
            if not req and not res:
                item.load_error = "no request() or response()"
        except Exception as ex:
            item.load_error = str(ex)
        return item

    def apply(
        self,
        msg: Any,
        direction: str,
        host: str,
        port: int,
        ctx: dict | None,
    ) -> tuple[str, Any]:
        """Run addons. Returns ('drop'|'forward', message)."""
        flow = AddonFlow(message=msg, direction=direction, host=host, port=int(port or 0), ctx=dict(ctx or {}))
        hook_name = "request" if msg.is_request else "response"
        with self._lock:
            addons = list(self._addons)
        for ad in addons:
            fn = ad.request if hook_name == "request" else ad.response
            if not fn:
                continue
            try:
                self._call_bounded(fn, flow, ad.name)
            except Exception as ex:
                _log.warning("addon %s %s: %s", ad.name, hook_name, ex)
            if flow._drop:
                return "drop", msg
        return "forward", msg

    def _call_bounded(self, fn: HookFn, flow: AddonFlow, name: str) -> None:
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(fn, flow)
            try:
                fut.result(timeout=ADDON_TIMEOUT_S)
            except FutTimeout:
                _log.warning("addon %s exceeded %.1fs (cancel note only)", name, ADDON_TIMEOUT_S)
                fut.cancel()


_shared: AddonManager | None = None
_shared_lock = threading.Lock()


def get_addon_manager() -> AddonManager:
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = AddonManager()
        return _shared