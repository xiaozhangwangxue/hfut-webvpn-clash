# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [
    ("console.html", "."),
    ("assets/app.ico", "assets"),
    ("assets/app.png", "assets"),
    ("assets/common_old.onnx", "assets"),
    ("assets/old_charset.json", "assets"),
]
binaries = []
hiddenimports = ["PIL._tkinter_finder", "pystray._win32", "certifi", "qrcode", "yaml", "client_configurator"]

for pkg in ("onnxruntime", "certifi", "cryptography"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

a = Analysis(
    ["app.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter.test", "unittest", "pydoc", "onnxruntime.quantization", "onnxruntime.tools", "cv2", "playwright"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="HFUT-WebVPN-Clash",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon="assets/app.ico",
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="HFUT-WebVPN-Clash",
)
