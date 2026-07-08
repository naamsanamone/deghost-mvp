# -*- mode: python ; coding: utf-8 -*-
"""
TrustLayer PyInstaller Spec
==============================
Bundles launcher + scanner + server + dashboard into a single EXE.
"""

import os

block_cipher = None
base_dir = os.path.dirname(os.path.abspath(SPEC))

a = Analysis(
    [os.path.join(base_dir, 'launcher.py')],
    pathex=[base_dir],
    binaries=[],
    datas=[
        (os.path.join(base_dir, 'dashboard.html'), '.'),
        (os.path.join(base_dir, 'precheck.html'), '.'),
        (os.path.join(base_dir, 'watchdog.py'), '.'),
    ],
    hiddenimports=[
        'scanner',
        'server',
        'precheck',
        'report',
        'capture',
        'fpdf',
        'fpdf.enums',
        'http.server',
        'json',
        'ctypes',
        'ctypes.wintypes',
        'hashlib',
        'subprocess',
        'urllib.request',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='TrustLayer',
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
)
