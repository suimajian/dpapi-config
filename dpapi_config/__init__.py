"""Encrypt selected fields of a JSON config file with Windows DPAPI.

The ciphertext is stored in place as ``"dpapi:<base64>"``, so the file stays a
plain JSON document that other tools can still read. Values that are already
encrypted are left alone, and plaintext secrets are migrated on first load.

Design rules (all deliberate):

* **Per-user, per-machine.** DPAPI keys are tied to the Windows account and the
  machine. Move the file to another machine and :func:`unprotect` raises
  :class:`CredentialError`; the caller should ask for the secret again.
* **Fail closed.** If DPAPI is unavailable, :func:`protect` raises instead of
  returning the input. A silent fallback would write plaintext while the UI and
  the docs claim everything is encrypted.
* **Atomic writes.** :func:`save` writes a temporary file and renames it, so an
  interrupted save cannot leave a half-written config behind.

Example::

    from dpapi_config import load, save

    PATHS = (("password",), ("ai", "api_key"))

    cfg = load("config.json", PATHS)      # plaintext in memory, ciphertext on disk
    cfg["ai"]["api_key"] = "sk-new"
    save("config.json", cfg, PATHS)       # encrypts the fields listed in PATHS
"""

from __future__ import annotations

__version__ = "0.1.5"

import base64
import binascii
import ctypes
import json
import os
import tempfile
import warnings
from ctypes import wintypes
from typing import Any, Iterable, Sequence

__all__ = [
    "PREFIX",
    "CredentialError",
    "available",
    "is_protected",
    "protect",
    "unprotect",
    "encrypt_config",
    "decrypt_config",
    "load",
    "save",
]

PREFIX = "dpapi:"

Path_ = Sequence[str]


class CredentialError(RuntimeError):
    """The ciphertext cannot be opened (different user, different machine, or corrupt)."""


class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _load_libs():
    if os.name != "nt":
        return None, None
    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError):
        return None, None
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB),
    ]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    return crypt32, kernel32


_crypt32, _kernel32 = _load_libs()

#: Do not show any DPAPI UI prompts.
_UI_FORBIDDEN = 0x1


def available() -> bool:
    """True when DPAPI can be used on this platform."""
    return _crypt32 is not None


def _looks_like_envelope(value: Any) -> bool:
    """True when *value* claims to be a ``dpapi:`` envelope, well formed or not."""
    return isinstance(value, str) and value.startswith(PREFIX)


def is_protected(value: Any) -> bool:
    """True when *value* is a ``dpapi:`` envelope this module can actually open.

    "Starts with ``dpapi:``" is not enough to answer the question the callers are
    really asking — *is this value already safe to write to disk?* A password that
    literally starts with ``dpapi:`` (``"dpapi:hunter2"``, or a token copied out of
    a doc where the prefix is part of the example) matched the prefix, was skipped
    by :func:`encrypt_config`, and was written in the clear while ``save()``
    reported success. Checking that the body actually base64-decodes to a DPAPI
    blob keeps the cheap path cheap and stops the fail-open.

    A malformed envelope answers ``False``, so it gets re-encrypted instead of
    being trusted. Values that are not strings are never envelopes.
    """
    if not _looks_like_envelope(value):
        return False
    body = value[len(PREFIX):].strip()
    if not body:
        return False
    try:
        raw = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return False
    # CryptProtectData writes a DATA_BLOB: a DWORD length followed by that many
    # bytes. Anything shorter than the length field cannot be one of ours.
    return len(raw) > 4


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def protect(text: str) -> str:
    """Encrypt one value and return its ``dpapi:`` envelope.

    Raises :class:`CredentialError` when DPAPI is unavailable. Never returns the
    input unchanged: a silent fallback is how plaintext ends up on disk while
    everything else says "encrypted".
    """
    if not available():
        raise CredentialError(
            "Windows DPAPI is not available (crypt32 could not be loaded); "
            "refusing to write the value in plaintext."
        )
    data_in, _keep = _blob(text.encode("utf-8"))
    data_out = _BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(data_in), None, None, None, None, _UI_FORBIDDEN,
        ctypes.byref(data_out),
    )
    if not ok:
        raise CredentialError(f"CryptProtectData failed, error {ctypes.get_last_error()}")
    try:
        raw = ctypes.string_at(data_out.pbData, data_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(data_out.pbData, ctypes.c_void_p))
    return PREFIX + base64.b64encode(raw).decode("ascii")


def unprotect(value: str) -> str:
    """Decrypt a ``dpapi:`` envelope. Plain values are returned unchanged.

    Anything that *claims* to be an envelope is decrypted or raises. Falling
    through to "return it unchanged" for a malformed one would hand the caller a
    ``dpapi:...`` string that looks like a secret and is not, so the check here is
    the loose prefix test, not :func:`is_protected`.
    """
    if not _looks_like_envelope(value):
        return value
    if not available():
        raise CredentialError("This is a Windows DPAPI envelope; the current platform cannot open it.")
    try:
        raw_blob = base64.b64decode(value[len(PREFIX):], validate=True)
    except Exception as e:  # noqa: BLE001 - anything undecodable counts as corrupt
        raise CredentialError(f"envelope payload is not valid base64: {e}") from e
    data_in, _keep = _blob(raw_blob)
    data_out = _BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(data_in), None, None, None, None, _UI_FORBIDDEN,
        ctypes.byref(data_out),
    )
    if not ok:
        raise CredentialError(
            "DPAPI decryption failed (usually a different Windows user or machine); "
            "ask the user to enter the secret again."
        )
    try:
        raw = ctypes.string_at(data_out.pbData, data_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(data_out.pbData, ctypes.c_void_p))
    return raw.decode("utf-8")


def _normalise_paths(paths: Iterable[Path_]) -> tuple:
    """Validate the ``paths`` argument and return it as a tuple of tuples.

    The documented shape is a sequence of sequences — ``(("password",),
    ("ai", "api_key"))``. Passing the flat ``("password",)`` is the mistake
    everybody makes once, and it used to fail *open*: each element is a
    ``str``, so ``path[:-1]`` walked the string character by character, every
    lookup missed, no field was encrypted, and :func:`save` reported success
    while writing the password in the clear.

    A bare string is therefore an error, not a one-key path. So is a path whose
    elements are not strings (``(("ai", 0),)``), which would silently miss the
    same way.
    """
    out = []
    for path in paths:
        if isinstance(path, str):
            raise CredentialError(
                f"paths must be sequences of keys, but {path!r} is a bare string; "
                f"write (({path!r},),) for a top-level field"
            )
        try:
            keys = tuple(path)
        except TypeError:
            raise CredentialError(
                f"each path must be a sequence of keys, got {type(path).__name__}"
            ) from None
        for key in keys:
            if not isinstance(key, str):
                raise CredentialError(
                    f"path keys must be strings, got {type(key).__name__} in {keys!r}"
                )
        out.append(keys)
    return tuple(out)


def _walk(cfg: dict, paths: Iterable[Path_]):
    """Yield ``(parent dict, key, value)`` for every existing path in *paths*."""
    for path in paths:
        if not path:
            continue
        node: Any = cfg
        for key in path[:-1]:
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(key)
        if isinstance(node, dict) and path[-1] in node:
            yield node, path[-1], node[path[-1]]


def decrypt_config(cfg: dict, paths: Iterable[Path_]) -> dict:
    """Decrypt in place and return the same dict."""
    for parent, key, value in _walk(cfg, _normalise_paths(paths)):
        if is_protected(value):
            parent[key] = unprotect(value)
    return cfg


def encrypt_config(cfg: dict, paths: Iterable[Path_], placeholders: Iterable[str] = ()) -> dict:
    """Encrypt in place and return the same dict. Placeholder values are skipped.

    ``None`` is skipped as well: in a config it means "not filled in yet", and
    raising on it would make the whole save fail for a form the user has not
    completed. Everything else that is not a string (``"password": 12345``) raises
    instead of being left alone: silently skipping would write that value to disk
    in the clear, which is the one thing this module promises not to do.
    """
    skip = set(placeholders)
    for parent, key, value in _walk(cfg, _normalise_paths(paths)):
        if value is None:
            continue
        if not isinstance(value, str):
            raise CredentialError(
                f"field {key!r} must hold a string to be encrypted; got "
                f"{type(value).__name__}. Convert it before saving, or drop it from "
                f"the paths list if it is not actually a secret."
            )
        if value not in skip and not is_protected(value):
            parent[key] = protect(value)
    return cfg


def _read_json(path: str | os.PathLike[str]) -> Any:
    """Parse *path* as JSON, accepting the encodings a Windows text editor writes.

    ``open(..., encoding="utf-8")`` rejects two files a user will absolutely
    produce with Notepad: one saved with a BOM (``utf-8-sig``) and one saved as
    "Unicode" (UTF-16 LE). The first raises ``JSONDecodeError: Unexpected UTF-8
    BOM``, the second ``UnicodeDecodeError``. Neither is a corrupt config — both
    are the same document — so the encodings are tried in order of likelihood and
    the original error is only reported when nothing works.
    """
    with open(path, "rb") as handle:
        raw = handle.read()
    if raw.startswith(b"\xef\xbb\xbf"):
        return json.loads(raw.decode("utf-8-sig"))
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return json.loads(raw.decode("utf-16"))
    return json.loads(raw.decode("utf-8"))


def _needs_migration(cfg: dict, paths: Iterable[Path_], placeholders: Iterable[str]) -> bool:
    """True when any listed field still holds plaintext that save would encrypt.

    A non-string value counts. It is not encrypted — :func:`encrypt_config` raises
    on it — but counting it here is what lets ``load(migrate=True)`` surface that
    mistake as a warning instead of ignoring the field forever.
    """
    skip = set(placeholders)
    for _, _, value in _walk(cfg, _normalise_paths(paths)):
        if value is None:
            continue
        if not isinstance(value, str):
            return True
        if value in skip or is_protected(value):
            continue
        return True
    return False


def load(path: str | os.PathLike[str], paths: Iterable[Path_],
         placeholders: Iterable[str] = (), *, migrate: bool = False) -> dict:
    """Read *path* and return a dict with decrypted values.

    ``migrate=True`` encrypts plaintext secrets found on disk and writes the file
    back, so a config written by an older build becomes encrypted after one read.
    It is off by default: reading should not write. A read-only config (Program
    Files, a network share, a signed image) still loads, and a failed migration is
    reported as a warning rather than turning ``load`` into an error.

    The migration is one-way: older builds cannot read ``dpapi:`` values.
    """
    paths = _normalise_paths(paths)
    cfg = _read_json(path)
    if not isinstance(cfg, dict):
        raise CredentialError(f"{path} does not contain a JSON object")
    needs_migration = migrate and _needs_migration(cfg, paths, placeholders)
    decrypt_config(cfg, paths)
    if needs_migration and available():
        try:
            save(path, cfg, paths, placeholders)
        except OSError as exc:
            warnings.warn(
                f"could not encrypt {path} in place ({exc}); continuing with the "
                f"decrypted values in memory",
                RuntimeWarning,
                stacklevel=2,
            )
        except CredentialError as exc:
            # A field that is not a string (``"port": 8080`` listed by mistake, or
            # a numeric token) made save raise. That is a caller error, and it must
            # not turn a read into a failure after the values are already decrypted.
            warnings.warn(
                f"could not encrypt {path} in place ({exc}); continuing with the "
                f"decrypted values in memory",
                RuntimeWarning,
                stacklevel=2,
            )
    return cfg


def save(path: str | os.PathLike[str], cfg: dict, paths: Iterable[Path_],
         placeholders: Iterable[str] = ()) -> None:
    """Write *cfg* to *path* with the sensitive fields encrypted.

    Fail closed: when DPAPI is unavailable and the config holds secrets, this
    raises instead of writing plaintext. The write itself is atomic
    (``mkstemp`` + :func:`os.replace`), so a crash cannot truncate the file.
    """
    paths = _normalise_paths(paths)
    if not available() and _needs_migration(cfg, paths, placeholders):
        raise CredentialError(
            "Windows DPAPI is not available, so the secrets in this config cannot be "
            "encrypted; refusing to write them to disk."
        )
    disk = encrypt_config(json.loads(json.dumps(cfg)), paths, placeholders)
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".config-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(disk, f, indent=4, ensure_ascii=False)
            f.write("\n")
            f.flush()
            # Without fsync the rename can land before the data does, and a power
            # cut leaves the new name pointing at a truncated file.
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _fsync_directory(parent)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _fsync_directory(directory: str) -> None:
    """Flush the directory entry so the rename itself survives a power loss."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return                      # not supported on Windows; best effort
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
