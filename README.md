# dpapi-config

Encrypt just the secrets in a JSON config file, with Windows DPAPI, and keep the
file readable by everything else.

```json
{
    "password": "dpapi:v1:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA...",
    "ai": { "api_key": "dpapi:v1:AQAAANCMnd8BFdERjHoAwE..." },
    "theme": "dark"
}
```

No master password, no key file, no extra dependency — DPAPI derives the key from
the logged-in Windows account, so there is nothing to store and nothing to leak
alongside the config.

## Install

```bash
pip install dpapi-config
```

## Why this exists

Most Python apps that need to remember a password put it in JSON in plaintext, or
invent a "key file" next to it (which is the same secret, one indirection away).
On Windows the OS already provides the right primitive. This package wraps it in
the two behaviours that actually matter:

**Encrypt in place.** Each configured field is replaced by `"dpapi:v1:<base64>"`
(the legacy `"dpapi:<base64>"` form is still read), so
the file is still one JSON document. Anything that reads the config keeps working;
only the values you listed become opaque.

**Fail closed.** If DPAPI is not available, `protect()` raises
`CredentialError` — it never returns the input. The first version of this code
returned the plaintext on failure, which meant a machine without DPAPI silently
wrote passwords to disk while the UI said "encrypted". Refusing to write is the
only safe behaviour.

## Platform

Windows only for encryption. The module imports fine everywhere, `available()`
returns `False` elsewhere, and the read path still works on a plaintext file —
but the encryption functions (`protect`, `encrypt_config`, `save`) raise
`CredentialError` rather than writing secrets in the clear.

## Use

```python
from dpapi_config import load, save

PATHS = (("password",), ("ai", "api_key"))
PLACEHOLDERS = ("", "sk-")      # "not filled in yet" values, never encrypted

cfg = load("config.json", PATHS, PLACEHOLDERS)     # plaintext in memory
cfg["ai"]["api_key"] = "sk-new"
save("config.json", cfg, PATHS, PLACEHOLDERS)      # ciphertext on disk
```

`load()` does **not** write, by default. Pass `migrate=True` to encrypt a file that
still holds plaintext — the first read then rewrites it in place:

```python
cfg = load("config.json", PATHS, PLACEHOLDERS, migrate=True)
```

`PATHS` is a sequence of key paths, so a top-level field is written as a
one-element path: `(("password",), ("ai", "api_key"))`. Passing the flat
`("password",)` — a single string where a path belongs — raises `CredentialError`
instead of quietly encrypting nothing. That shape used to iterate the string
character by character, match no field, and let `save()` report success while
writing the password in the clear.

The migration is one-way: older builds that do not know about `dpapi:` envelopes
will read the file as if the secret were missing, so ship both changes together.
If the file cannot be rewritten (read-only media, a directory the user cannot
write to), `load` emits a `RuntimeWarning` and returns the decrypted values —
reading never fails because writing did.

Everything else the package does is mechanical: `encrypt_config` /
`decrypt_config` operate on a dict you already loaded, `protect` / `unprotect`
work on single strings.

## Semantics worth knowing

| Situation | Behaviour |
| --- | --- |
| DPAPI unavailable, writing a config with secrets | `CredentialError`, nothing written |
| DPAPI unavailable, reading an encrypted value | `CredentialError` (ask the user again) |
| Ciphertext from a different Windows user or machine | `CredentialError` |
| Secret field holds a non-string (`"password": 12345`) | `CredentialError` — never silently written in the clear |
| Secret field is `null` (not filled in yet) | left as `null`, not encrypted, save succeeds |
| Value is a placeholder (`""`, `"sk-"`, …) | left as-is, not encrypted |
| Path does not exist in the config | skipped |
| Path goes through a list (`servers[0].token`) | not supported; list indices are not walked |
| `load()` on a plaintext file | returns values, writes nothing unless `migrate=True` |
| `migrate=True` on a read-only file | `RuntimeWarning`, values still returned |
| `migrate=True` where DPAPI is unavailable | `RuntimeWarning` — plaintext is still on disk, never silent |
| Corrupt/truncated envelope on read | `CredentialError` from both `unprotect` and `decrypt_config` |
| Legacy plaintext password starting with `dpapi:` | `load(migrate=True)` encrypts it; a plain `load()` raises (see below) |
| Empty path `()` in `paths` | `CredentialError` — it would encrypt nothing |
| `cfg` not a dict, or contains `NaN`/`Infinity` | `CredentialError`, nothing written |
| Save interrupted | temp file removed, old config untouched, data is `fsync`ed before the rename |

Saving preserves the existing file's permissions: POSIX mode bits are copied to
the replacement, and on Windows the security descriptor (owner, group, DACL) is
copied best-effort — so an ACL you tightened with `icacls` is not reset by the
next save. This module still does not *tighten* anything itself; if the config
lives somewhere shared, set the ACL yourself, preferably on the directory
(which atomic replace cannot reset). A symlinked config path is followed: the
target is replaced and the link kept, so no plaintext copy is left behind.

One deliberate trade-off: a value that *claims* to be an envelope (`dpapi:…`)
but is corrupt raises `CredentialError` on read, from both `unprotect` and
`decrypt_config` — a damaged ciphertext must not be handed back as if it were
the secret. The cost is that a legacy plaintext password literally starting
with `dpapi:` raises on a plain `load()`; `load(migrate=True)` handles that
file by encrypting first and decrypting after. New ciphertext is written as
`dpapi:v1:…`, and `is_protected` validates the DPAPI blob structure (version +
provider GUID), so `dpapi:` plus arbitrary valid base64 is treated as the
plaintext it is. Note `is_protected` is a structural check only — an envelope
from another machine still passes it and raises in `unprotect`.

## Scope and non-goals

Deliberately not in this package, so you know what you are getting:

- **No ACL tightening.** Existing permissions are preserved across saves, but
  nothing is tightened for you. Putting a config in a shared location and
  relying on this module to protect it will not work — use `icacls` /
  `SetFileSecurity`, preferably on the directory.
- **No keychain or credential-manager backend.** It is DPAPI, nothing else; the
  ciphertext is only readable by the same Windows user on the same machine.
- **No encryption of non-string values.** A number, list or dict where a secret is
  expected raises `CredentialError` instead of being written in the clear. `null`
  is the one exception: it means "not filled in yet" and is left alone.
- **No list traversal.** `servers[0].token` is not a supported path; keep secrets
  as direct string keys.
- **Not portable.** Encryption raises off Windows; reading a plaintext config
  still works there, but this is not a cross-platform secrets store.

## Status

0.1.6 — on PyPI (`pip install dpapi-config`). 0.1.6 closes the remaining
fail-open shapes found in review: an empty path `()` no longer silently encrypts
nothing, `is_protected` validates the DPAPI blob structure instead of accepting
any valid base64 (new ciphertext is written as `dpapi:v1:…`, legacy envelopes
still read), corrupt envelopes raise consistently from `unprotect` and
`decrypt_config`, `load(migrate=True)` warns instead of staying silent when
DPAPI is unavailable, saves preserve the existing file's permissions and follow
symlinks, and `save` refuses non-dict configs and `NaN`/`Infinity`. Publishing
is OIDC-only: a `v*` tag runs the tests, then `publish.yml` uploads via Trusted
Publishing; `release.yml` only builds artifacts. Earlier: 0.1.0 is yanked
because its project page still carried the pre-release README. 0.1.5 closes a second fail-open, this one in
the `paths` argument itself: the flat `("password",)` — one string where a path
belongs — iterated the string character by character, matched no field, and let
`save()` report success while writing the secret in the clear. A bare string is
now a `CredentialError`, and so is a path key that is not a string. 0.1.4 closes a
fail-open in the one place it matters: a password that literally starts with
`dpapi:` — `dpapi:hunter2`, or a token copied out of a doc where the prefix is
part of the example — matched the "already encrypted" test, so `save()` skipped
it and wrote the plaintext to disk. The test became "starts with `dpapi:` *and* is
a well-formed, non-empty envelope", so a lookalike is
encrypted like any other string (0.1.6 tightens that test further, above). 0.1.3 reads a config saved with a UTF-8 BOM or
as UTF-16 ("Unicode" in Notepad), which used to fail with `JSONDecodeError` or
`UnicodeDecodeError` on a file that is not actually corrupt, and `load(migrate=True)`
now warns instead of raising when a listed field is not a string — a read must not
fail because the caller listed a port number by mistake. No token lives in this repository.

## Tests

```bash
python -m pytest -q
```

Thirty-six cases, including a password that starts with `dpapi:` and must come
back out of `load()` unchanged *and* be ciphertext on disk.

The DPAPI cases are skipped on non-Windows, so the same suite runs in CI on both
Ubuntu and Windows:

```yaml
strategy:
  matrix:
    os: [ubuntu-latest, windows-latest]
```

## Licence

MIT.
