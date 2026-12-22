# -*- mode: python ; coding: utf-8 -*-
# Freeze FastAPI backend as portable pnm-api.exe (no system Python required).
from PyInstaller.utils.hooks import collect_all, collect_submodules

datas = []
binaries = []
hiddenimports = [
    "brotli",
    "PIL",
    "PIL.Image",
    "cryptography",
    "fastapi",
    "starlette",
    "uvicorn",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "httpx",
    "anyio",
    "sniffio",
    "pydantic",
    "pydantic_core",
    "multipart",
    "email_validator",
]

for pkg in ("cryptography", "scapy", "uvicorn", "fastapi", "starlette", "pydantic", "anyio"):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

hiddenimports += collect_submodules("pnm")
hiddenimports += [
    "pnm",
    "pnm.app",
    "pnm.app.main",
    "pnm.app.server",
    "pnm.app.deps",
    "pnm.app.models",
    "pnm.app.state",
    "pnm.app.routes",
    "pnm.app.routes.agent",
    "pnm.app.routes.capture",
    "pnm.app.routes.health",
    "pnm.app.routes.http_events",
    "pnm.app.routes.httpclient",
    "pnm.app.routes.monitor",
    "pnm.app.routes.proxy",
    "pnm.app.routes.rules",
    "pnm.app.routes.watch",
    "pnm.app.routes.weblab",
    "pnm.core.mitm.rules",
    "pnm.core.mitm.proxy",
    "pnm.core.mitm.tls_capture",
    "pnm.core.net.sniff",
    "pnm.core.net.win",
    "pnm.core.net.toolkit",
    "pnm.core.net.dissect",
    "pnm.core.net.http_reasm",
    "pnm.core.net.follow_stream",
    "pnm.weblab.pentest",
    "pnm.weblab.fingerprint",
    "pnm.weblab.nmap",
    "pnm.weblab.intruder",
    "pnm.app.routes.intruder",
    "pnm.agent.state",
]

a = Analysis(
    ["../pnm/__main__.py"],
    pathex=[".."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "matplotlib",
        "mpl_toolkits",
        "PyQt6",
        "PyQt5",
        "PySide6",
        "PySide2",
        "IPython",
        "jupyter",
        "notebook",
        "numpy",
        "pandas",
        "scipy",
        "tkinter",
        "mcp",
        "pnm.mcp",
        "pnm.legacy",
        "pnm.legacy.tk_app",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="pnm-api",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="pnm-api",
)
