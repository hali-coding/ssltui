"""Passphrase encryption for data that leaves this machine.

A random data key encrypts the data, and a key derived from the passphrase
(scrypt) encrypts the data key, so changing the passphrase does not mean
re-encrypting everything.

``openssl enc`` has no authenticated mode, so this is encrypt-then-MAC:
AES-256-CTR by openssl, which derives a fresh key and IV from the secret and a
random salt each time, then HMAC-SHA256 over the ciphertext and a *label*. The
label says what the data is, so one object cannot be passed off as another.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

from ssltui.openssl import run_openssl

_MAGIC = b"SSLTUI1\n"
_MAC_LEN = 32
# The secret is a random 256-bit key, not a passphrase: PBKDF2 only spreads it.
_CIPHER = ["enc", "-aes-256-ctr", "-pbkdf2", "-iter", "1000", "-md", "sha256"]

# About 128 MB and half a second per guess.
_SCRYPT = {"n": 2**17, "r": 8, "p": 1}
# Twice that, and no more than 4 passes, for records written by later versions.
_MAX_SCRYPT_MEMORY = 257 * 2**20  # the passes add a little
_MAX_SCRYPT_PASSES = 4


class VaultError(Exception):
    """The data was changed, or the key or passphrase is wrong."""


def new_key() -> bytes:
    return secrets.token_bytes(32)


def _subkey(key: bytes, purpose: str) -> bytes:
    return hmac.digest(key, f"ssltui {purpose}".encode(), "sha256")


def sign(key: bytes, label: str, data: bytes) -> bytes:
    name = label.encode()
    message = len(name).to_bytes(4, "big") + name + data
    return hmac.digest(_subkey(key, "mac"), message, "sha256")


def encrypt(key: bytes, label: str, data: bytes) -> bytes:
    body = run_openssl(
        [*_CIPHER, "-e", "-salt"], input=data, secret=_subkey(key, "enc").hex()
    )
    return _MAGIC + sign(key, label, body) + body


def decrypt(key: bytes, label: str, blob: bytes) -> bytes:
    start = len(_MAGIC) + _MAC_LEN
    mac, body = blob[len(_MAGIC) : start], blob[start:]
    if not blob.startswith(_MAGIC) or not hmac.compare_digest(
        mac, sign(key, label, body)
    ):
        raise VaultError("authentication failed")
    return run_openssl([*_CIPHER, "-d"], input=body, secret=_subkey(key, "enc").hex())


def wrap_key(key: bytes, passphrase: str) -> dict:
    """Return a JSON-safe record from which *passphrase* recovers *key*."""
    salt = secrets.token_bytes(16)
    wrapped = encrypt(_derive(passphrase, salt, **_SCRYPT), "data key", key)
    return {
        "kdf": "scrypt",
        **_SCRYPT,
        "salt": base64.b64encode(salt).decode(),
        "data_key": base64.b64encode(wrapped).decode(),
    }


def unwrap_key(record: dict, passphrase: str) -> bytes:
    try:
        params = {k: int(record[k]) for k in _SCRYPT}
        # The record comes from the bucket: do not let it exhaust our memory.
        if (
            record["kdf"] != "scrypt"
            or min(params.values()) < 1
            or 128 * params["r"] * (params["n"] + params["p"]) > _MAX_SCRYPT_MEMORY
            or params["p"] > _MAX_SCRYPT_PASSES
        ):
            raise VaultError("unsupported key derivation settings")
        salt = base64.b64decode(record["salt"], validate=True)
        wrapped = base64.b64decode(record["data_key"], validate=True)
        derived = _derive(passphrase, salt, **params)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise VaultError(f"unreadable key record: {exc}") from exc
    return decrypt(derived, "data key", wrapped)


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        passphrase.encode(),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=256 * n * r + 2**20,
        dklen=32,
    )
