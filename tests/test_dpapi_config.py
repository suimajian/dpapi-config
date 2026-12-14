from __future__ import annotations

import json
import os

import pytest

from dpapi_config import (
    CredentialError,
    available,
    decrypt_config,
    encrypt_config,
    is_protected,
    load,
    protect,
    save,
    unprotect,
)

PATHS = (("password",), ("ai", "api_key"))
PLACEHOLDERS = ("", "sk-")

win_only = pytest.mark.skipif(not available(), reason="Windows DPAPI not available")


@win_only
def test_roundtrip():
    env = protect("hunter2")
    assert env.startswith("dpapi:")
    assert unprotect(env) == "hunter2"


@win_only
def test_ciphertext_differs_per_call():
    # DPAPI salts each call; identical plaintext must not produce identical bytes.
    assert protect("same") != protect("same")


def test_plain_value_is_returned_unchanged():
    assert unprotect("not encrypted") == "not encrypted"
    assert not is_protected("not encrypted")


def test_is_protected_requires_a_real_envelope():
    """A ``dpapi:`` prefix is a claim, not proof; a password may start with one.

    ``is_protected`` used to be ``value.startswith("dpapi:")``, so a password
    written ``dpapi:hunter2`` was treated as already-encrypted, skipped by
    ``encrypt_config`` and saved in the clear while ``save()`` reported success.
    """
    assert is_protected(protect("x")) if available() else True
    assert not is_protected("dpapi:hunter2"), "a password that starts with the prefix is not an envelope"
    assert not is_protected("dpapi:AAAA"), "too short to be a DATA_BLOB"
    assert not is_protected("dpapi:not base64!!")
    assert not is_protected("dpapi:")
    assert not is_protected("DPAPI:AAAA"), "the prefix is case-sensitive"
    assert not is_protected(None)
    assert not is_protected(12345)


@win_only
def test_prefix_password_is_encrypted_not_skipped():
    """End to end for the fail-open above: the value must not reach the disk.

    Windows-only because it has to actually encrypt: off Windows ``protect``
    raises ``CredentialError`` by design, which is the correct answer but not the
    one this test is asking about. The decision logic itself — "a prefix is a
    claim, not proof" — is covered on every platform by
    ``test_is_protected_requires_a_real_envelope``.
    """
    import json

    cfg = {"password": "dpapi:hunter2"}
    encrypt_config(cfg, [("password",)])
    on_disk = json.dumps(cfg)
    assert "hunter2" not in on_disk, f"plaintext reached the config: {on_disk!r}"
    assert is_protected(cfg["password"])


def test_unprotect_rejects_bad_base64():
    with pytest.raises(CredentialError):
        unprotect("dpapi:not base64!!")


@win_only
def test_config_encrypt_decrypt_roundtrip():
    cfg = {"password": "pw", "ai": {"api_key": "sk-live"}, "other": "keep"}
    encrypt_config(cfg, PATHS)
    assert is_protected(cfg["password"])
    assert is_protected(cfg["ai"]["api_key"])
    assert cfg["other"] == "keep"

    decrypt_config(cfg, PATHS)
    assert cfg == {"password": "pw", "ai": {"api_key": "sk-live"}, "other": "keep"}


def test_placeholders_are_not_encrypted():
    # No DPAPI call happens for placeholder values, so this runs everywhere.
    cfg = {"password": "", "ai": {"api_key": "sk-"}}
    encrypt_config(cfg, PATHS, PLACEHOLDERS)
    assert cfg["password"] == ""
    assert cfg["ai"]["api_key"] == "sk-"


def test_missing_paths_are_skipped():
    # No field matches, so no DPAPI call happens; runs everywhere.
    cfg = {"ai": {"nope": "x"}}
    encrypt_config(cfg, (("ai", "api_key"), ("missing", "deep", "key")))
    assert cfg == {"ai": {"nope": "x"}}


@win_only
def test_save_and_load_persist_ciphertext(tmp_path):
    path = tmp_path / "config.json"
    save(path, {"password": "pw", "ai": {"api_key": "sk-live"}}, PATHS, PLACEHOLDERS)

    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["password"].startswith("dpapi:")
    assert raw["ai"]["api_key"].startswith("dpapi:")

    assert load(path, PATHS, PLACEHOLDERS) == {"password": "pw", "ai": {"api_key": "sk-live"}}


@win_only
def test_load_migrates_plaintext_in_place_when_asked(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"password": "legacy"}), encoding="utf-8")

    assert load(path, PATHS, migrate=True)["password"] == "legacy"
    assert json.loads(path.read_text(encoding="utf-8"))["password"].startswith("dpapi:")


@win_only
def test_load_does_not_write_by_default(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"password": "legacy"}), encoding="utf-8")
    before = path.stat().st_mtime_ns

    assert load(path, PATHS)["password"] == "legacy"
    assert path.stat().st_mtime_ns == before
    assert json.loads(path.read_text(encoding="utf-8"))["password"] == "legacy"


@win_only
def test_load_survives_a_read_only_file(tmp_path):
    """A read-only config must still load when migration was requested."""
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"password": "legacy"}), encoding="utf-8")
    os.chmod(path, 0o444)
    try:
        with pytest.warns(RuntimeWarning):
            cfg = load(path, PATHS, migrate=True)
        assert cfg["password"] == "legacy"
    finally:
        os.chmod(path, 0o666)


def test_non_string_secret_raises_instead_of_writing_plaintext(tmp_path):
    path = tmp_path / "config.json"
    with pytest.raises(CredentialError):
        save(path, {"password": 12345}, PATHS)
    assert not path.exists(), "nothing may be written when a secret cannot be encrypted"


@win_only
def test_save_is_atomic_and_leaves_no_temp_files(tmp_path):
    path = tmp_path / "config.json"
    save(path, {"password": "pw"}, PATHS)
    save(path, {"password": "pw2"}, PATHS)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json"]


def test_load_rejects_non_object(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(CredentialError):
        load(path, PATHS)


def test_load_accepts_a_utf8_bom(tmp_path):
    """Notepad and Visual Studio write a BOM; the file is still valid JSON.

    Reading it as plain UTF-8 raised ``JSONDecodeError: Unexpected UTF-8 BOM``,
    which tells the user their config is corrupt when it is not.
    """
    path = tmp_path / "config.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"password": "pw"}).encode("utf-8"))
    assert load(path, PATHS) == {"password": "pw"}


def test_load_accepts_utf16(tmp_path):
    """Notepad's "Unicode" option writes UTF-16 LE with a BOM."""
    path = tmp_path / "config.json"
    path.write_bytes(json.dumps({"password": "pw"}).encode("utf-16"))
    assert load(path, PATHS) == {"password": "pw"}


def test_load_migration_warns_on_a_non_string_field(tmp_path):
    """``migrate=True`` must not turn a read into an exception.

    ``save`` correctly refuses to encrypt a non-string (it would write plaintext),
    but ``load`` already has the decrypted values and should keep them.

    Windows only: on POSIX ``available()`` is false, the migration is skipped
    outright, and there is no save to warn about.
    """
    if not available():
        pytest.skip("DPAPI is Windows only; there is no migration to warn about")
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"port": 8080}), encoding="utf-8")
    with pytest.warns(RuntimeWarning, match="could not encrypt"):
        assert load(path, (("port",),), migrate=True) == {"port": 8080}
    assert json.loads(path.read_text(encoding="utf-8"))["port"] == 8080


def test_save_reports_a_missing_parent_directory(tmp_path):
    """A mistyped directory must say so, not leak the mkstemp path.

    Windows only: off Windows ``save`` fails closed with CredentialError before it
    ever looks at the directory, which is the correct behaviour but a different
    error than this test is about.
    """
    if not available():
        pytest.skip("save() fails closed without DPAPI; the directory is never touched")
    with pytest.raises(OSError):
        save(tmp_path / "no-such-dir" / "config.json", {"password": "pw"}, PATHS)


def test_null_secret_is_left_as_null(tmp_path):
    """``null`` means "not filled in yet": save must not fail, and must not encrypt."""
    path = tmp_path / "config.json"
    save(path, {"user": "me", "password": None}, PATHS)
    assert json.loads(path.read_text(encoding="utf-8"))["password"] is None
    assert load(path, PATHS)["password"] is None


def test_version_matches_pyproject():
    import pathlib
    import re

    import dpapi_config

    repo = pathlib.Path(__file__).resolve().parents[1]
    declared = re.search(r'^version = "([^"]+)"', (repo / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    assert declared, "version missing from pyproject.toml"
    assert declared.group(1) == dpapi_config.__version__


def test_readme_status_names_the_current_version():
    """The Status paragraph is hand-edited; keep it honest."""
    import pathlib
    import re

    import dpapi_config as mod

    repo = pathlib.Path(__file__).resolve().parents[1]
    readme = (repo / "README.md").read_text(encoding="utf-8")
    status = re.search(r"^## Status\n\n(.+?)(?:\n\n|\Z)", readme, re.S | re.M)
    assert status, "README has no Status paragraph"
    assert mod.__version__ in status.group(1), (
        f"README Status does not mention {mod.__version__}: {status.group(1)[:80]!r}"
    )


# --- regressions found while reviewing 0.1.4 ---------------------------------


def test_flat_paths_string_is_an_error_not_a_silent_skip(tmp_path):
    """The classic mistake must fail loudly: it used to write plaintext."""
    cfg = {"password": "hunter2"}
    with pytest.raises(CredentialError):
        encrypt_config(cfg, ("password",))
    assert cfg["password"] == "hunter2", "nothing may be encrypted halfway"


def test_non_string_path_key_is_an_error(tmp_path):
    with pytest.raises(CredentialError):
        encrypt_config({"ai": {"keys": ["a"]}}, (("ai", "keys", 0),))


def test_save_with_flat_paths_does_not_write_plaintext(tmp_path):
    p = tmp_path / "config.json"
    with pytest.raises(CredentialError):
        save(str(p), {"password": "hunter2"}, ("password",))
    assert not p.exists(), "a rejected save must not leave a plaintext file"


@win_only
def test_nested_roundtrip_with_tuples_still_works(tmp_path):
    p = tmp_path / "config.json"
    paths = (("ai", "api_key"),)
    save(str(p), {"ai": {"api_key": "sk-1"}}, paths)
    assert load(str(p), paths)["ai"]["api_key"] == "sk-1"
    assert "sk-1" not in p.read_text(encoding="utf-8")


# --- regressions found while reviewing 0.1.5 (fixed in 0.1.6) ----------------


def test_empty_path_is_an_error_not_a_silent_skip(tmp_path):
    """``((),)`` used to be skipped, writing the secret in the clear."""
    cfg = {"password": "hunter2"}
    with pytest.raises(CredentialError):
        encrypt_config(cfg, ((),))
    assert cfg["password"] == "hunter2"
    p = tmp_path / "config.json"
    with pytest.raises(CredentialError):
        save(str(p), cfg, ((),))
    assert not p.exists()


def test_is_protected_requires_dpapi_blob_structure():
    """Valid base64 is not proof: the payload must carry the DPAPI header."""
    import base64

    lookalike = "dpapi:" + base64.b64encode(b"hunter2hunter2hunter2").decode()
    assert not is_protected(lookalike)
    header = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")
    real_shape = "dpapi:" + base64.b64encode(header + b"\x00" * 32).decode()
    assert is_protected(real_shape), "legacy dpapi: envelopes stay readable"
    assert is_protected("dpapi:v1:" + real_shape[len("dpapi:"):])
    assert is_protected("  " + real_shape + "  "), "hand-edited whitespace"
    assert not is_protected("dpapi:v1:not base64!!")


def test_decrypt_config_and_unprotect_agree_on_corrupt_envelope():
    for bad in ("dpapi:not base64!!", "dpapi:AAAA", "dpapi:v1:AAAA"):
        with pytest.raises(CredentialError):
            unprotect(bad)
        cfg = {"password": bad}
        with pytest.raises(CredentialError):
            decrypt_config(cfg, PATHS)
        assert cfg["password"] == bad, "failed decrypt leaves cfg untouched"


def test_load_migrate_warns_when_dpapi_unavailable(tmp_path):
    if available():
        pytest.skip("DPAPI available; migration would succeed, not warn")
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"password": "legacy"}), encoding="utf-8")
    with pytest.warns(RuntimeWarning, match="still on disk"):
        assert load(path, PATHS, migrate=True)["password"] == "legacy"


def test_placeholders_generator_and_bare_string():
    cfg = {"password": "", "ai": {"api_key": "sk-"}}
    encrypt_config(cfg, PATHS, (x for x in PLACEHOLDERS))
    assert cfg == {"password": "", "ai": {"api_key": "sk-"}}
    with pytest.raises(CredentialError):
        encrypt_config(cfg, PATHS, "sk-")
    with pytest.raises(CredentialError):
        encrypt_config(cfg, PATHS, None)
    with pytest.raises(CredentialError):
        encrypt_config(cfg, PATHS, [123])


def test_save_rejects_non_dict_and_nan(tmp_path):
    p = tmp_path / "config.json"
    with pytest.raises(CredentialError):
        save(str(p), ["not", "a", "dict"], PATHS)
    with pytest.raises(CredentialError):
        save(str(p), {"password": None, "x": float("nan")}, PATHS)
    assert not p.exists()
    p.write_text('{"x": NaN}', encoding="utf-8")
    with pytest.raises(CredentialError):
        load(str(p), PATHS)


def test_encrypt_failure_leaves_cfg_untouched():
    cfg = {"password": "pw", "ai": {"api_key": 12345}}
    with pytest.raises(CredentialError):
        encrypt_config(cfg, PATHS)
    assert cfg == {"password": "pw", "ai": {"api_key": 12345}}


def test_protect_unprotect_reject_non_strings():
    for bad in (None, b"bytes", 12345):
        with pytest.raises(CredentialError):
            protect(bad)
        with pytest.raises(CredentialError):
            unprotect(bad)


def test_save_preserves_posix_mode_and_follows_symlink(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX mode bits; Windows ACL copy is best-effort")
    target = tmp_path / "real.json"
    target.write_text(json.dumps({"password": None}), encoding="utf-8")
    os.chmod(target, 0o640)
    link = tmp_path / "config.json"
    link.symlink_to(target)
    save(str(link), {"password": None, "theme": "dark"}, PATHS)
    assert link.is_symlink(), "the link itself must be kept"
    assert json.loads(target.read_text(encoding="utf-8"))["theme"] == "dark"
    assert (target.stat().st_mode & 0o777) == 0o640
