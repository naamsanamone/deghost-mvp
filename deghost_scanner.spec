# -*- mode: python ; coding: utf-8 -*-
# DeGhost Scanner — PyInstaller build spec
# Build with: pyinstaller deghost_scanner.spec

import sys

a = Analysis(
    ['scanner.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[
        'json',
        'urllib.request',
        'urllib.parse',
        'urllib.error',
        'subprocess',
        'threading',
        'ctypes',
        'ctypes.wintypes',
        'hashlib',
        'uuid',
        'platform',
        'ssl',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter', 'unittest', 'xmlrpc', 'pydoc', 'doctest',
        'difflib', 'pickle', 'sqlite3', 'xml', 'pdb',
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='deghost-scanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
    version_info=None,
)
