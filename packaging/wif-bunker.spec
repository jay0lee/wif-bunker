# -*- mode: python ; coding: utf-8 -*-
"""WIF Bunker PyInstaller spec — pure-Python single-directory build."""

import os
import sys
from PyInstaller.utils.hooks import collect_all, collect_submodules, copy_metadata

block_cipher = None

# ── Hidden imports & collected binary/data assets ──
# Signer backends are imported lazily.
hiddenimports = [
    'dpop_signer_yubikey',
    'dpop_signer_pkcs11',
    'dpop_signer_fido2_previewsign',
    'google.auth.dpop',
]
binaries = []
datas = []

for pkg_mod in ('yubikit', 'ykman', 'pkcs11', 'fido2'):
    try:
        hiddenimports += collect_submodules(pkg_mod)
    except Exception:
        pass

if sys.platform == 'win32':
    hiddenimports += ['dpop_signer_windows_certstore']
elif sys.platform == 'darwin':
    hiddenimports += ['dpop_signer_macos_secureenclave']
elif sys.platform.startswith('linux'):
    hiddenimports += ['dpop_signer_linux_tpm']
    try:
        d_tpm, b_tpm, h_tpm = collect_all('tpm2_pytss')
        datas += d_tpm
        binaries += b_tpm
        hiddenimports += h_tpm
    except Exception:
        hiddenimports.append('tpm2_pytss')

# ── Package metadata ──
for pkg in ('google-auth', 'requests', 'cryptography', 'certifi', 'urllib3', 'charset-normalizer'):
    try:
        datas += copy_metadata(pkg, recursive=True)
    except Exception:
        pass

# ── Excludes ──
excludes = [
    'tkinter',
    'unittest',
    'xmlrpc',
    'pydoc',
    'doctest',
    'test',
]

a = Analysis(
    ['wif_bunker/cli.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

version_file = 'version_info.txt' if os.path.exists('version_info.txt') else None
codesign_identity = os.environ.get('codesign_identity') or None
entitlements_file = 'packaging/macos/entitlements.plist' if os.path.exists('packaging/macos/entitlements.plist') else None

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='wif-bunker',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=codesign_identity,
    entitlements_file=entitlements_file,
    version=version_file,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='wif-bunker',
    contents_directory='lib',
)
