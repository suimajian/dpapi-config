"""Encrypt selected fields of a JSON config file with Windows DPAPI.

The ciphertext is stored in place as ``"dpapi:v1:<base64>"`` (the legacy
``"dpapi:<base64>"`` form is still read), so the file stays a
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

__version__ = "0.1.6"

import base64
import binascii
import stat
import ctypes
import json
import os
import tempfile
import warnings
from ctypes import wintypes
from typing import Any, Iterable, Sequence

__all__ = [
    "PREFIX",
    "PREFIX_V1",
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

#: Current envelope prefix. The ``v1`` marker makes a malformed envelope
#: unambiguous: anything claiming ``dpapi:v1:`` is ciphertext or corrupt, never
#: a legacy plaintext password that happens to start with the prefix.
PREFIX_V1 = "dpapi:v1:"

# A CryptProtectData blob starts with a DWORD version (1) followed by the
# DPAPI provider GUID {df9d8cd0-151d-11d1-8c7a-00c04fc297eb} in little-endian
# field order. Checking that structure is what separates a real envelope from
# a plaintext password that is ``dpapi:`` plus valid base64.
_DPAPI_BLOB_HEADER = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")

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
    """True when *value* claims to be a ``dpapi:`` envelope, well formed or not.

    Surrounding whitespace is ignored: a hand-edited config value such as
    ``" dpapi:v1:... "`` is still an envelope claim, and every entry point
    (``is_protected``, ``unprotect``, ``decrypt_config``) must agree on that.
    """
    return isinstance(value, str) and value.strip().startswith(PREFIX)


def _envelope_body(value: str) -> str:
    """Return the base64 body of an envelope claim, whitespace stripped."""
    text = value.strip()
    if text.startswith(PREFIX_V1):
        return text[len(PREFIX_V1):].strip()
    return text[len(PREFIX):].strip()


def _decode_envelope(value: str) -> bytes | None:
    """Decode an envelope claim, or ``None`` when it is not a DPAPI blob.

    Structural validation only: the payload must base64-decode and start with
    the DPAPI blob header (version DWORD + provider GUID). That proves the
    value was produced by ``CryptProtectData`` (or crafted to look like it);
    it does **not** prove this machine or user can open it — only
    :func:`unprotect` can answer that, by trying.
    """
    body = _envelope_body(value)
    if not body:
        return None
    try:
        raw = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) <= len(_DPAPI_BLOB_HEADER) or not raw.startswith(_DPAPI_BLOB_HEADER):
        return None
    return raw


def is_protected(value: Any) -> bool:
    """True when *value* is a structurally valid DPAPI envelope.

    "Starts with ``dpapi:``" is not enough to answer the question the callers
    are really asking — *is this value already safe to write to disk?* A
    password that literally starts with ``dpapi:`` matched the prefix, was
    skipped by :func:`encrypt_config`, and was written in the clear while
    ``save()`` reported success. Requiring valid base64 was not enough
    either: ``dpapi:<base64 of anything>`` still passed. The body must now
    decode to bytes carrying the DPAPI blob header, which a plaintext
    password does not.

    This is a structural check, not a decryption attempt: an envelope from
    another machine or user still answers ``True`` here and raises in
    :func:`unprotect`. A malformed envelope answers ``False``, so
    :func:`encrypt_config` re-encrypts it instead of trusting it. Values
    that are not strings are never envelopes.
    """
    return _looks_like_envelope(value) and _decode_envelope(value) is not None


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def protect(text: str) -> str:
    """Encrypt one value and return its ``dpapi:`` envelope.

    Raises :class:`CredentialError` when DPAPI is unavailable. Never returns the
    input unchanged: a silent fallback is how plaintext ends up on disk while
    everything else says "encrypted".
    """
    if not isinstance(text, str):
        raise CredentialError(
            f"protect() needs a string, got {type(text).__name__}"
        )
    if not available():
        raise CredentialError(
            "Windows DPAPI is not available (crypt32 could not be loaded); "
            "refusing to write the value in plaintext."
        )
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise CredentialError(f"value is not encodable as UTF-8: {e}") from e
    data_in, _keep = _blob(encoded)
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
    return PREFIX_V1 + base64.b64encode(raw).decode("ascii")


def unprotect(value: str) -> str:
    """Decrypt a ``dpapi:`` envelope. Plain values are returned unchanged.

    Anything that *claims* to be an envelope is decrypted or raises
    :class:`CredentialError` — including a malformed one. Falling through to
    "return it unchanged" for a corrupt envelope would hand the caller a
    ``dpapi:...`` string that looks like a secret and is not.
    :func:`decrypt_config` applies exactly the same rule, so the two APIs
    never disagree about the same input.

    The cost of that consistency: a legacy *plaintext* password that
    literally starts with ``dpapi:`` in a config file raises here instead of
    being returned. :func:`load` with ``migrate=True`` still handles that
    file (it encrypts first, then decrypts); without migration, rename the
    value or migrate once. A plaintext value held in memory is unaffected:
    :func:`encrypt_config` encrypts it like any other string.
    """
    if not isinstance(value, str):
        raise CredentialError(
            f"unprotect() needs a string, got {type(value).__name__}"
        )
    if not _looks_like_envelope(value):
        return value
    raw_blob = _decode_envelope(value)
    if raw_blob is None:
        raise CredentialError(
            "value claims to be a dpapi: envelope but is not a well-formed "
            "DPAPI blob (corrupt, truncated, or a plaintext password that "
            "starts with the prefix; load(migrate=True) migrates the latter)"
        )
    if not available():
        raise CredentialError("This is a Windows DPAPI envelope; the current platform cannot open it.")
    data_in, _keep = _blob(raw_blob)
    data_out = _BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(data_in), None, None, None, None, _UI_FORBIDDEN,
        ctypes.byref(data_out),
    )
    if not ok:
        raise CredentialError(
            f"DPAPI decryption failed, error {ctypes.get_last_error()} "
            "(usually a different Windows user or machine); "
            "ask the user to enter the secret again."
        )
    try:
        raw = ctypes.string_at(data_out.pbData, data_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(data_out.pbData, ctypes.c_void_p))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise CredentialError(f"decrypted value is not valid UTF-8: {e}") from e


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
    if paths is None or isinstance(paths, (str, bytes)):
        raise CredentialError(
            "paths must be a sequence of key paths, e.g. ((\"password\",),)"
        )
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
        if not keys:
            raise CredentialError(
                "each path must name a field; an empty path () would silently "
                "encrypt nothing and write the secret in the clear"
            )
        for key in keys:
            if not isinstance(key, str):
                raise CredentialError(
                    f"path keys must be strings, got {type(key).__name__} in {keys!r}"
                )
        out.append(keys)
    return tuple(out)


def _normalise_placeholders(placeholders: Iterable[str]) -> frozenset:
    """Materialise *placeholders* once, rejecting the shapes that fail open.

    A generator used to be consumed by the first internal ``set()`` and then
    silently empty for every later check. A bare string was split into a set
    of characters, so the placeholder never matched. Both are caller errors
    and now raise, in the same style as :func:`_normalise_paths`.
    """
    if placeholders is None or isinstance(placeholders, (str, bytes)):
        raise CredentialError(
            "placeholders must be a sequence of strings, e.g. ('', 'sk-'); "
            f"got {type(placeholders).__name__}"
        )
    out = []
    for item in placeholders:
        if not isinstance(item, str):
            raise CredentialError(
                f"placeholders must be strings, got {type(item).__name__}"
            )
        out.append(item)
    return frozenset(out)


def _walk(cfg: dict, paths: Iterable[Path_]):
    """Yield ``(parent dict, key, value)`` for every existing path in *paths*."""
    for path in paths:
        node: Any = cfg
        for key in path[:-1]:
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(key)
        if isinstance(node, dict) and path[-1] in node:
            yield node, path[-1], node[path[-1]]


def decrypt_config(cfg: dict, paths: Iterable[Path_]) -> dict:
    """Decrypt in place and return the same dict.

    Envelope claims follow :func:`unprotect` exactly: a malformed or
    unopenable envelope raises :class:`CredentialError` instead of being
    handed back as if it were the secret. ``None`` and non-string values are
    left alone on the read path (a number in the file is the caller's data,
    not ciphertext); the write path is stricter and refuses them.

    Two-phase: every value is decrypted before any assignment, so a failure
    halfway leaves *cfg* untouched instead of half-decrypted.
    """
    pending = []
    for parent, key, value in _walk(cfg, _normalise_paths(paths)):
        if _looks_like_envelope(value):
            pending.append((parent, key, unprotect(value)))
    for parent, key, value in pending:
        parent[key] = value
    return cfg


def encrypt_config(cfg: dict, paths: Iterable[Path_], placeholders: Iterable[str] = ()) -> dict:
    """Encrypt in place and return the same dict. Placeholder values are skipped.

    ``None`` is skipped as well: in a config it means "not filled in yet", and
    raising on it would make the whole save fail for a form the user has not
    completed. Everything else that is not a string (``"password": 12345``) raises
    instead of being left alone: silently skipping would write that value to disk
    in the clear, which is the one thing this module promises not to do.

    Two-phase: every value is encrypted before any assignment, so a failure
    halfway leaves *cfg* untouched instead of half-encrypted.
    """
    skip = _normalise_placeholders(placeholders)
    pending = []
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
            pending.append((parent, key, protect(value)))
    for parent, key, value in pending:
        parent[key] = value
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
    def parse(text: str) -> Any:
        # NaN/Infinity are not JSON; Python accepts them by default and other
        # tools then choke on the file. Reject them on the way in, and
        # save() refuses to write them (allow_nan=False).
        def reject(constant: str) -> Any:
            raise CredentialError(f"config contains non-JSON constant {constant!r}")
        return json.loads(text, parse_constant=reject)

    if raw.startswith(b"\xef\xbb\xbf"):
        return parse(raw.decode("utf-8-sig"))
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return parse(raw.decode("utf-16"))
    return parse(raw.decode("utf-8"))


def _needs_migration(cfg: dict, paths: Iterable[Path_], placeholders: Iterable[str]) -> bool:
    """True when any listed field still holds plaintext that save would encrypt.

    A non-string value counts. It is not encrypted — :func:`encrypt_config` raises
    on it — but counting it here is what lets ``load(migrate=True)`` surface that
    mistake as a warning instead of ignoring the field forever.
    """
    skip = _normalise_placeholders(placeholders)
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
    reported as a warning rather than turning ``load`` into an error. When DPAPI
    is unavailable the migration cannot happen at all; that is also a
    ``RuntimeWarning``, never silence — the plaintext is still on disk and the
    caller asked for it not to be.

    The migration is one-way: older builds cannot read ``dpapi:`` values.
    """
    paths = _normalise_paths(paths)
    placeholders = _normalise_placeholders(placeholders)
    cfg = _read_json(path)
    if not isinstance(cfg, dict):
        raise CredentialError(f"{path} does not contain a JSON object")
    needs_migration = migrate and _needs_migration(cfg, paths, placeholders)
    if needs_migration and not available():
        warnings.warn(
            f"could not encrypt {path} in place (Windows DPAPI is not "
            f"available); the plaintext secrets are still on disk",
            RuntimeWarning,
            stacklevel=2,
        )
    elif needs_migration:
        # Encrypt first, decrypt after: a legacy plaintext password that
        # literally starts with "dpapi:" is not a valid envelope, so
        # decrypting first would raise before migration could fix it.
        # save() skips values that are already envelopes, so a mixed file
        # (some fields encrypted, some not) migrates correctly.
        try:
            save(path, cfg, paths, placeholders)
        except (OSError, CredentialError) as exc:
            # Read-only media, or a field that is not a string listed by
            # mistake: a read must not fail because writing did.
            warnings.warn(
                f"could not encrypt {path} in place ({exc}); continuing with "
                f"the values in memory",
                RuntimeWarning,
                stacklevel=2,
            )
    decrypt_config(cfg, paths)
    return cfg


def _copy_permissions(src: str, dst: str) -> None:
    """Give the temp file *dst* the permissions of the file it will replace.

    Atomic replace creates a brand-new file, so without this step every save
    resets the config's permissions to whatever the directory inherits —
    silently undoing an ACL the user tightened with ``icacls``. POSIX: copy
    the mode bits (and ownership where permitted). Windows: copy the
    security descriptor (owner, group, DACL) via advapi32. Best effort on
    Windows: if the descriptor cannot be copied, the save still proceeds and
    the README tells users to tighten the *directory* ACL, which replace
    cannot reset.
    """
    try:
        st = os.stat(src)
    except OSError:
        return  # new file: mkstemp's 0600 is the right default
    if os.name == "nt":
        _copy_windows_security_descriptor(src, dst)
        return
    try:
        os.chmod(dst, stat.S_IMODE(st.st_mode))
    except OSError:
        pass
    try:
        os.chown(dst, st.st_uid, st.st_gid)
    except (OSError, AttributeError):
        pass


def _copy_windows_security_descriptor(src: str, dst: str) -> None:
    """Copy owner/group/DACL from *src* to *dst*; silently give up on failure."""
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    except (AttributeError, OSError):
        return
    # OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
    # DACL_SECURITY_INFORMATION. SACL needs SE_SECURITY_NAME privilege and is
    # deliberately not copied.
    info = 0x00000001 | 0x00000002 | 0x00000004
    needed = wintypes.DWORD(0)
    advapi32.GetFileSecurityW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetFileSecurityW.restype = wintypes.BOOL
    advapi32.SetFileSecurityW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p,
    ]
    advapi32.SetFileSecurityW.restype = wintypes.BOOL
    advapi32.GetFileSecurityW(src, info, None, 0, ctypes.byref(needed))
    if needed.value == 0:
        return
    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetFileSecurityW(src, info, buf, needed.value,
                                     ctypes.byref(needed)):
        return
    advapi32.SetFileSecurityW(dst, info, buf)


def save(path: str | os.PathLike[str], cfg: dict, paths: Iterable[Path_],
         placeholders: Iterable[str] = ()) -> None:
    """Write *cfg* to *path* with the sensitive fields encrypted.

    Fail closed: when DPAPI is unavailable and the config holds secrets, this
    raises instead of writing plaintext. The write itself is atomic
    (``mkstemp`` + :func:`os.replace`), so a crash cannot truncate the file,
    and the replacement carries the old file's permissions (POSIX mode;
    Windows security descriptor, best effort) instead of resetting them.

    A symlinked *path* is followed: the link target is replaced and the link
    itself kept, so no plaintext copy is left behind at the target. *cfg*
    must be a dict and JSON-native; ``NaN``/``Infinity`` are refused rather
    than written as non-standard JSON.
    """
    if not isinstance(cfg, dict):
        raise CredentialError(
            f"cfg must be a dict (a JSON object), got {type(cfg).__name__}; "
            f"load() would refuse to read back anything else"
        )
    paths = _normalise_paths(paths)
    placeholders = _normalise_placeholders(placeholders)
    if not available() and _needs_migration(cfg, paths, placeholders):
        raise CredentialError(
            "Windows DPAPI is not available, so the secrets in this config cannot be "
            "encrypted; refusing to write them to disk."
        )
    try:
        disk = encrypt_config(
            json.loads(json.dumps(cfg, allow_nan=False)), paths, placeholders
        )
    except ValueError as exc:
        raise CredentialError(f"cfg is not JSON-serialisable: {exc}") from exc
    target = os.path.realpath(path) if os.path.islink(path) else os.fspath(path)
    parent = os.path.dirname(os.path.abspath(target))
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".config-", suffix=".tmp")
    try:
        _copy_permissions(target, tmp)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(disk, f, indent=4, ensure_ascii=False, allow_nan=False)
            f.write("\n")
            f.flush()
            # Without fsync the rename can land before the data does, and a power
            # cut leaves the new name pointing at a truncated file.
            os.fsync(f.fileno())
        os.replace(tmp, target)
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
