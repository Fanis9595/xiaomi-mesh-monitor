"""Φύλαξη του κωδικού του router με την κρυπτογράφηση των Windows (DPAPI, μόνο για τον τρέχοντα χρήστη).
Ο κωδικός δεν γράφεται ποτέ σε καθαρό κείμενο, δεν τυπώνεται και δεν μπαίνει σε log."""
from __future__ import annotations

import ctypes
import os
import pathlib
from ctypes import wintypes

ENTROPY = b"Diktyo/router-admin/v1"     # επιπλέον «αλάτι»: άλλη εφαρμογή με DPAPI δεν το ξεκλειδώνει κατά λάθος


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> tuple[_Blob, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


_crypt = ctypes.WinDLL("crypt32.dll")
_kernel = ctypes.WinDLL("kernel32.dll")
_kernel.LocalFree.argtypes = [ctypes.c_void_p]


def _call(fn, data: bytes) -> bytes:
    src, _keep1 = _blob(data)
    ent, _keep2 = _blob(ENTROPY)
    out = _Blob()
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if not fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):
        raise OSError("DPAPI απέτυχε")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.memset(out.pbData, 0, out.cbData)       # σβήσε το αποκρυπτογραφημένο πριν το ελευθερώσεις
        _kernel.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def protect(data: bytes) -> bytes:
    return _call(_crypt.CryptProtectData, data)


def unprotect(data: bytes) -> bytes:
    return _call(_crypt.CryptUnprotectData, data)


def save(path: pathlib.Path, password: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(protect(password.encode("utf-8")))
    os.replace(tmp, path)


def load(path: pathlib.Path) -> str | None:
    try:
        return unprotect(path.read_bytes()).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def forget(path: pathlib.Path) -> None:
    path.unlink(missing_ok=True)
