"""Start using S3 storage: check the settings, then create or join a CA there.

The checks and ``save_settings`` are shared by ``ssltui s3 setup`` and the TUI's init
dialog; ``probe`` and ``install`` are the dialog's. Nothing here prints or asks.
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from ssltui import config, s3store, storage
from ssltui.s3 import S3Error
from ssltui.storage import StorageError

MIN_PASSPHRASE_LEN = 12

# What a data directory holds once it has, or had, a CA.
_CA_NAMES = ("ca.key", "ca.crt", "ca.db", "ca.crl", "api_token", "storage.json")


# ---------------------------------------------------------------------------
# What the user typed
# ---------------------------------------------------------------------------


def check_endpoint(raw: str) -> str:
    try:
        url = urlsplit(raw.strip())
        valid = (
            url.scheme in ("https", "http")
            and url.hostname
            and url.port != 0  # reading it also checks it
            and url.username is None
            and not url.query
            and not url.fragment
            and raw.strip().isascii()
            and not re.search(r"\s", raw.strip())
        )
    except ValueError:
        valid = False
    if not valid:
        raise StorageError(
            "The endpoint must be a URL, such as "
            "https://<account>.r2.cloudflarestorage.com"
        )
    return raw.strip().rstrip("/")


def check_credentials(key_id: str, secret: str) -> dict:
    for what, value in (("access key ID", key_id), ("secret access key", secret)):
        if not value:
            raise StorageError(f"The {what} is missing.")
        if not re.fullmatch(r"[!-~]+", value):
            raise StorageError(f"The {what} has a space or another odd character.")
    return {"access_key_id": key_id, "secret_access_key": secret}


def check_name(what: str, value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
        raise StorageError(f"Invalid {what}: {value!r}")
    return value


def check_prefix(value: str) -> str:
    value = value.strip("/")
    if value and not all(
        re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", part) for part in value.split("/")
    ):
        raise StorageError(f"Invalid prefix: {value!r}")
    return value


def check_strength(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise StorageError(
            f"The passphrase must have at least {MIN_PASSPHRASE_LEN} characters."
        )


def check_unused(root: Path) -> None:
    """Refuse a data directory that holds (part of) a CA."""
    found = [name for name in _CA_NAMES if (root / name).exists()]
    certs = root / "certs"
    if certs.exists() and any(certs.iterdir()):
        found.append("certs")
    if found:
        raise StorageError(
            f"{root} already holds files of a CA ({', '.join(found)}). To use S3 "
            "from here, start ssltui with an empty --dir."
        )


# ---------------------------------------------------------------------------
# Test the service
# ---------------------------------------------------------------------------


def probe(root: Path, settings: dict, credentials: dict) -> bool | None:
    """Test access to the bucket, by writing and deleting a small object.

    Returns None if there is no CA under the prefix yet, else whether the one
    there is encrypted. Raises StorageError, worded for whoever typed the
    settings, if they do not work. Changes nothing on this machine.
    """
    backend = s3store.S3Backend(root, settings, credentials)
    # Someone is waiting for the answer, and can try again.
    backend.client = replace(backend.client, timeout=10.0, attempts=1)
    try:
        # Writing first: a web server that is no S3 service may answer any GET.
        backend.check_conditional_writes()
        return backend.is_encrypted_remotely() if backend.exists() else None
    except StorageError as exc:
        if isinstance(exc.__cause__, S3Error):
            raise StorageError(_explain(exc.__cause__, settings)) from exc
        raise


def _explain(error: S3Error, settings: dict) -> str:
    """Say which of the settings an S3 error points at."""
    bucket = settings["bucket"]
    match error.code:
        case "NoSuchBucket":
            hint = f"There is no bucket {bucket!r} at this endpoint."
        case "InvalidAccessKeyId":
            hint = "The access key ID is not known at this endpoint."
        case "SignatureDoesNotMatch":
            hint = "The secret access key does not belong to this access key ID."
        case "AuthorizationHeaderMalformed" | "InvalidRegionName" | "PermanentRedirect":
            hint = f"The region {settings['region']!r} looks wrong for this bucket."
        case "RequestTimeTooSkewed":
            hint = "The clock of this machine is wrong."
        case _ if error.status is None:
            return f"No answer from S3: {error}"
        case "" if error.status < 500:
            hint = "This does not look like an S3 endpoint."
        case _ if error.status == 401:
            hint = "The access key ID or the secret access key is wrong."
        case _ if error.status == 403:
            hint = (
                f"This access key may not read and write objects in {bucket!r}, "
                "or the bucket name is wrong."
            )
        case _:
            hint = "The S3 service refused the test."
    return f"{hint} The answer was: {error}"


# ---------------------------------------------------------------------------
# Create or join
# ---------------------------------------------------------------------------


def install(
    root: Path,
    settings: dict,
    credentials: dict,
    passphrase: str | None,
    create: Callable[[Path], None] | None,
) -> None:
    """Set up *root*, which has no CA yet, to use the CA in S3.

    *create* makes a new CA in the directory it is given, which is then uploaded.
    Without it, the CA already in the bucket is fetched.

    Everything happens in a staging directory, and moves into place only when the
    CA is stored. So a failure leaves nothing here. If the upload succeeded but
    its answer got lost, the CA is in the bucket and can be joined.
    """
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (
        storage.locked(root),
        tempfile.TemporaryDirectory(dir=root, prefix=".init-") as tmp,
    ):
        check_unused(root)
        staging = Path(tmp)
        backend = s3store.S3Backend(staging, settings, credentials)
        storage.set_passphrase(staging, passphrase)
        try:
            if create is None:
                with storage.locked(staging):
                    backend.join()
            else:
                create(staging)
                with storage.locked(staging):
                    backend.create()
        finally:
            storage.set_passphrase(staging, None)
            s3store.forget_key(staging)
        save_settings(staging, settings, credentials)
        _move_into_place(staging, root)
    s3store.forget_key(root)  # of another CA this process may have used here
    storage.set_passphrase(root, passphrase)


def save_settings(root: Path, settings: dict, credentials: dict) -> None:
    """Switch the data directory to S3."""
    config.write_json_private(config.s3_credentials_path(root), credentials)
    # Last: this is what makes the switch.
    config.write_json_private(config.storage_settings_path(root), settings)


def _move_into_place(staging: Path, root: Path) -> None:
    # The certificate is what makes a CA exist, and storage.json what puts it in
    # S3. In this order, being cut off leaves a state that `s3 setup` resumes.
    last = ["ca.crt", "storage.json"]
    names = [p.name for p in staging.iterdir() if p.name not in [".lock", *last]]
    moved: list[str] = []
    try:
        for name in [*names, *last]:
            os.replace(staging / name, root / name)
            moved.append(name)
    except BaseException:
        for name in reversed(moved):
            os.replace(root / name, staging / name)
        raise
