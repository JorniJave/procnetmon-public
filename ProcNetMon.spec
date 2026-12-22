# -*- mode: python ; coding: utf-8 -*-
# Prefer: pyinstaller packaging/ProcNetMon.spec
from PyInstaller.utils.hooks import collect_all

datas = []
binaries = []
hiddenimports = [
    "brotli", "PIL", "PIL.Image", "PIL.ImageTk", "cryptography",
    "tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox", "tkinter.simpledialog",
    "pnm", "pnm.app", "pnm.app.main", "pnm.app.server",
    "pnm.core.mitm.rules", "pnm.core.mitm.proxy", "pnm.weblab.pentest", "pnm.legacy.tk_app",
]

for pkg in ("cryptography", "scapy"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

a = Analysis(
    ["pnm/legacy/tk_app.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["matplotlib", "mpl_toolkits", "PyQt6", "PyQt5", "PySide6", "PySide2", "IPython", "jupyter"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="ProcNetMon", debug=False, bootloader_ignore_signals=False,
    strip=False, upx=True, console=False, disable_windowed_traceback=False,
    argv_emulation=False, target_arch=None, codesign_identity=None, entitlements_file=None,
)
