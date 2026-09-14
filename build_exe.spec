# -*- mode: python ; coding: utf-8 -*-
"""
DeGhost Scanner — PyInstaller Build Spec
=========================================
Builds a single-file portable .exe that includes:
  - scanner.py (main detection engine)
  - capture.py (evidence screenshot module)

Usage:
  pyinstaller build_exe.spec

Output:
  dist/DeGhost-Scanner.exe  (~12-15 MB standalone binary)
"""

import os

block_cipher = None

a = Analysis(
    ['scanner.py'],
    pathex=[os.path.abspath('.')],
    binaries=[],
    datas=[],
    hiddenimports=[
        'ctypes',
        'ctypes.wintypes',
        'hashlib',
        'json',
        'subprocess',
        'urllib.request',
        'urllib.error',
        'urllib.parse',
        'threading',
        'datetime',
        'struct',
        'capture',
        'tkinter',
        'tkinter.messagebox',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Exclude unnecessary stdlib modules to reduce size
        'unittest',
        'pydoc',
        'doctest',
        'xmlrpc',
        'html.parser',
        'multiprocessing',
        'asyncio',
        'concurrent',
        'sqlite3',
        'decimal',
        'fractions',
        'statistics',
        'csv',
        'configparser',
        'logging',
        'xml',
        'pdb',
        'profile',
        'cProfile',
        'trace',
        'distutils',
        'lib2to3',
        'ensurepip',
        'venv',
        'idlelib',
        'turtle',
        'turtledemo',
        'test',
    ],
    noarchive=False,
    optimize=2,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='DeGhost-Scanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,         # Console app — shows scan output in terminal
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,            # TODO: Add deghost.ico when available
    version_info=None,
    manifest=None,
    uac_admin=False,      # IMPORTANT: No admin/UAC elevation required
)
