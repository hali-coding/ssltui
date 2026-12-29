"""``ssltui s3``: keep the CA in an S3-compatible bucket, and look after it.

Also holds the passphrase prompt that the other commands use in S3 mode.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit

from ssltui import config, storage
from ssltui.openssl import CAError
from ssltui.storage import StorageError, StorageLockedError, WrongPassphraseError

MIN_PASSPHRASE_LEN = 12

_NO_ENCRYPTION_WARNING = """\
WARNING: encryption is off. Anyone who can read this bucket gets the CA key, all
private keys and the API token, and can issue certificates your machines trust."""


# ---------------------------------------------------------------------------
# Passphrase prompt and refresh for the other commands
# ---------------------------------------------------------------------------


def prepare(root: Path, *, change: bool) -> None:
    """Get the working copy ready before a command runs. No-op for local storage.

    With *change*, asks for the passphrase right away. Without it, only if there
    is something new to decrypt. A problem is a warning, not an error: reading
    works from the local copy, and a change that cannot be stored fails by itself.
    """
    try:
        settings = storage.load_settings(root)
        if settings is None:
            return
        if change and not unlock(root, settings):
            print(
                "WARN no S3 passphrase given: certs can be read, not changed.",
                file=sys.stderr,
            )
        try:
            storage.backend(root).refresh()
        except StorageLockedError:
            if change or not unlock(root, settings):
                raise
            storage.backend(root).refresh()
    except (CAError, sqlite3.Error, OSError) as exc:
        print(f"WARN using the local copy of the CA: {exc}", file=sys.stderr)


def unlock(root: Path, settings: dict) -> bool:
    """Ask for the passphrase if one is needed and there is a terminal."""
    if not settings.get("encrypted") or settings.get("passphrase_file"):
        return True
    if not sys.stdin.isatty():
        return False
    for _ in range(3):
        entered = getpass.getpass("S3 passphrase (Enter to continue read-only): ")
        if not entered:
            return False
        storage.set_passphrase(root, entered)
        try:
            _s3(root).unlock()
        except WrongPassphraseError as exc:
            storage.set_passphrase(root, None)
            print(exc, file=sys.stderr)
        else:
            return True
    return False


# ---------------------------------------------------------------------------
# ssltui s3 ...
# ---------------------------------------------------------------------------


def add_parser(sub: argparse._SubParsersAction) -> None:
    s3 = sub.add_parser("s3", help="Keep the CA in S3-compatible storage")
    cmds = s3.add_subparsers(dest="s3_cmd", required=True)

    setup = cmds.add_parser(
        "setup",
        help="Move this CA to S3, or fetch the CA already there",
        description=(
            "Use an S3 bucket as the main store. If the bucket already holds a CA, "
            "this machine joins it; otherwise the local CA is uploaded. Keys are "
            "read from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or asked for, "
            "and saved in the data directory."
        ),
    )
    setup.add_argument("--endpoint", required=True, metavar="URL")
    setup.add_argument("--bucket", required=True)
    setup.add_argument("--region", default="auto", help="Default: auto")
    setup.add_argument(
        "--prefix", default="ssltui", help="Folder in the bucket (default: ssltui)"
    )
    setup.add_argument(
        "--no-encryption",
        action="store_true",
        help="Store the CA, private keys included, unencrypted",
    )
    setup.add_argument(
        "--passphrase-file",
        metavar="FILE",
        help="Read the passphrase from FILE, now and for unattended use",
    )

    cmds.add_parser("status", help="Show the S3 settings and sync state")
    cmds.add_parser("sync", help="Fetch changes and upload pending audit events")

    unattended = cmds.add_parser(
        "unattended", help="Let cron and services run without asking the passphrase"
    )
    choice = unattended.add_mutually_exclusive_group(required=True)
    choice.add_argument(
        "--passphrase-file", metavar="FILE", help="File only you can read (0600)"
    )
    choice.add_argument("--off", action="store_true", help="Ask again from now on")

    passphrase = cmds.add_parser("passphrase", help="Change the passphrase")
    passphrase.add_argument(
        "--new-passphrase-file",
        metavar="FILE",
        help="Read the new passphrase from FILE, now and for unattended use",
    )

    cmds.add_parser("snapshots", help="List the snapshots that can be restored")
    restore = cmds.add_parser("restore", help="Bring back the certs of a snapshot")
    restore.add_argument("snapshot", type=int, help="Number from 's3 snapshots'")

    disable = cmds.add_parser("disable", help="Go back to local storage")
    disable.add_argument(
        "--keep-local-copy",
        action="store_true",
        help="Use the local copy as it is, if S3 or the passphrase is lost",
    )


def run(args: argparse.Namespace) -> None:
    root = config.data_dir()
    try:
        if args.s3_cmd == "setup":
            _setup(root, args)
            return
        settings = storage.load_settings(root)
        if settings is None:
            raise StorageError(f"The CA at {root} uses local storage.")
        if args.s3_cmd == "status":
            sys.exit(_status(root, settings))
        keep_local = args.s3_cmd == "disable" and args.keep_local_copy
        if args.s3_cmd != "unattended" and not keep_local:
            unlock(root, settings)
        {
            "sync": _sync,
            "unattended": _unattended,
            "passphrase": _passphrase,
            "snapshots": _snapshots,
            "restore": _restore,
            "disable": _disable,
        }[args.s3_cmd](root, settings, args)
    except (CAError, OSError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


def _s3(root: Path, settings: dict | None = None, credentials: dict | None = None):
    from ssltui.s3store import S3Backend

    settings = settings or storage.load_settings(root)
    if settings is None:
        raise StorageError(f"The CA at {root} uses local storage.")
    return S3Backend(root, settings, credentials)


def _setup(root: Path, args: argparse.Namespace) -> None:
    if storage.is_remote(root):
        raise StorageError(
            "This data directory already uses S3. See 'ssltui s3 status'."
        )
    settings = {
        "backend": "s3",
        "endpoint": _check_endpoint(args.endpoint),
        "bucket": _check_name("bucket", args.bucket),
        "region": _check_name("region", args.region),
        "prefix": _check_prefix(args.prefix),
        "encrypted": not args.no_encryption,
    }
    if args.passphrase_file:
        if args.no_encryption:
            raise StorageError("--passphrase-file has no use with --no-encryption.")
        path = Path(args.passphrase_file).expanduser().resolve()
        storage.read_passphrase_file(path)
        settings["passphrase_file"] = str(path)

    backend = _s3(root, settings, _ask_credentials())
    joining = backend.exists()
    has_ca = (
        config.ca_key_path(root).exists()
        or config.ca_cert_path(root).exists()
        or config.db_path(root).exists()
    )
    resuming = joining and has_ca and backend.can_resume()
    if joining and has_ca and not resuming:
        raise StorageError(
            f"Both the bucket (prefix {settings['prefix']!r}) and {root} hold a CA. "
            "Pick another --prefix to upload this one, or an empty --dir to join."
        )
    if not joining and not (
        config.ca_key_path(root).exists() and config.ca_cert_path(root).exists()
    ):
        raise StorageError(
            f"There is no CA in the bucket or at {root}. Create one first with "
            "'ssltui', then run this again."
        )
    if joining and backend.is_encrypted_remotely() != settings["encrypted"]:
        raise StorageError(
            "The CA in this bucket is encrypted; run this without --no-encryption."
            if args.no_encryption
            else "The CA in this bucket is not encrypted. If you expected that, "
            "add --no-encryption."
        )

    if args.no_encryption:
        print(_NO_ENCRYPTION_WARNING, file=sys.stderr)
    else:
        _setup_passphrase(root, settings, confirm=not joining)

    backend.check_conditional_writes()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    # If this is cut off once the CA is stored, running it again resumes. A join
    # cut off while unpacking needs an empty directory: it may hold half a CA.
    with storage.locked(root):
        if resuming:
            backend.resume()
        elif joining:
            backend.join()
        else:
            backend.create()
        config.write_json_private(
            config.s3_credentials_path(root),
            {
                "access_key_id": backend.client.access_key_id,
                "secret_access_key": backend.client.secret_access_key,
            },
        )
        # Last: this is what switches the data directory to S3.
        config.write_json_private(config.storage_settings_path(root), settings)

    where = f"{settings['bucket']}/{settings['prefix']}".rstrip("/")
    print(f"OK {'joined the CA in' if joining else 'CA moved to'} {where}")
    print(f"  {root} stays a working copy, with unencrypted keys as before.")
    if settings["encrypted"]:
        print("  Without the passphrase, the CA in S3 cannot be recovered.")
        if not args.passphrase_file:
            print("  Cron renewal needs 'ssltui s3 unattended --passphrase-file FILE'.")


def _setup_passphrase(root: Path, settings: dict, confirm: bool) -> None:
    if settings.get("passphrase_file"):
        passphrase = storage.get_passphrase(root, settings)
        if confirm:
            _check_strength(passphrase)
        return
    if not sys.stdin.isatty():
        raise StorageError(
            "A passphrase is required. Use --passphrase-file, or run in a terminal."
        )
    if confirm:
        print("Choose a passphrase. If you lose it, the CA in S3 is lost too.")
        storage.set_passphrase(root, _ask_new_passphrase())
    else:
        storage.set_passphrase(root, getpass.getpass("S3 passphrase: "))


def _ask_new_passphrase() -> str:
    while True:
        first = getpass.getpass("New passphrase: ")
        try:
            _check_strength(first)
        except StorageError as exc:
            print(exc, file=sys.stderr)
            continue
        if getpass.getpass("Repeat it: ") == first:
            return first
        print("They differ, try again.", file=sys.stderr)


def _check_strength(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise StorageError(
            f"The passphrase must have at least {MIN_PASSPHRASE_LEN} characters."
        )


def _ask_credentials() -> dict:
    key_id = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
    if not (key_id and secret):
        if not sys.stdin.isatty():
            raise StorageError("Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.")
        key_id = input("Access key ID: ").strip()
        secret = getpass.getpass("Secret access key: ").strip()
    return {"access_key_id": key_id, "secret_access_key": secret}


def _check_endpoint(raw: str) -> str:
    url = urlsplit(raw.strip())
    if (
        url.scheme not in ("https", "http")
        or not url.hostname
        or url.username is not None
        or url.query
        or url.fragment
    ):
        raise StorageError(
            "The endpoint must be a URL, such as "
            "https://<account>.r2.cloudflarestorage.com"
        )
    return raw.strip().rstrip("/")


def _check_name(what: str, value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
        raise StorageError(f"Invalid {what}: {value!r}")
    return value


def _check_prefix(value: str) -> str:
    value = value.strip("/")
    if value and not all(
        re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", part) for part in value.split("/")
    ):
        raise StorageError(f"Invalid prefix: {value!r}")
    return value


def _status(root: Path, settings: dict) -> int:
    backend = _s3(root, settings)
    problem = ""
    try:
        backend.refresh()
    except CAError as exc:
        problem = str(exc)
    state = backend.state()
    rows = [
        ("Endpoint", settings["endpoint"]),
        ("Bucket", settings["bucket"]),
        ("Prefix", settings["prefix"] or "(none)"),
        ("Encryption", "on" if settings["encrypted"] else "OFF"),
    ]
    if settings["encrypted"]:
        rows.append(("Unattended", settings.get("passphrase_file") or "off"))
    rows += [
        ("Snapshot", str(state.generation)),
        ("Since", state.synced or "never"),
        ("Up to date", "unknown" if problem else "yes"),
        ("Pending events", str(backend.pending_events())),
    ]
    for label, value in rows:
        print(f"{label + ':':<16}{value}")
    if problem:
        print(f"WARN {problem}", file=sys.stderr)
    return 1 if problem else 0


def _sync(root: Path, settings: dict, args: argparse.Namespace) -> None:
    backend = _s3(root)
    backend.refresh()
    backend.flush()
    print(f"OK in sync with snapshot {backend.state().generation}")


def _unattended(root: Path, settings: dict, args: argparse.Namespace) -> None:
    if not settings["encrypted"]:
        raise StorageError("The CA in S3 is not encrypted, so no passphrase is needed.")
    if args.off:
        settings.pop("passphrase_file", None)
        print("OK the passphrase is asked for from now on. The file was not deleted.")
    else:
        path = Path(args.passphrase_file).expanduser().resolve()
        settings["passphrase_file"] = str(path)
        _s3(root, settings).unlock()
        print(f"OK commands and cron jobs read the passphrase from {path}")
    config.write_json_private(config.storage_settings_path(root), settings)


def _passphrase(root: Path, settings: dict, args: argparse.Namespace) -> None:
    backend = _s3(root)
    backend.unlock()
    if args.new_passphrase_file:
        path = Path(args.new_passphrase_file).expanduser().resolve()
        new = storage.read_passphrase_file(path)
        _check_strength(new)
    elif sys.stdin.isatty():
        path = None
        new = _ask_new_passphrase()
    else:
        raise StorageError("Use --new-passphrase-file, or run in a terminal.")
    backend.change_passphrase(new)
    print("OK passphrase changed. Other machines need the new one from now on.")
    if path is not None:
        settings["passphrase_file"] = str(path)
        config.write_json_private(config.storage_settings_path(root), settings)
    elif settings.get("passphrase_file"):
        print(f"  Put the new passphrase in {settings['passphrase_file']} too.")


def _snapshots(root: Path, settings: dict, args: argparse.Namespace) -> None:
    print(f"{'SNAPSHOT':<10} CREATED")
    for entry in _s3(root).history():
        print(f"{entry['generation']:<10} {entry['created']}")


def _restore(root: Path, settings: dict, args: argparse.Namespace) -> None:
    backend = _s3(root)
    backend.restore(args.snapshot)
    print(
        f"OK restored the certs of snapshot {args.snapshot} as snapshot "
        f"{backend.state().generation}"
    )
    print("  Certs issued since then are no longer listed, but not revoked either.")


def _disable(root: Path, settings: dict, args: argparse.Namespace) -> None:
    if args.keep_local_copy:
        print(
            "WARNING: changes in S3 that this machine has not fetched are left out.",
            file=sys.stderr,
        )
        if not _s3(root).state().clean:
            print(
                "WARNING: the last change here was cut off, so the local copy may "
                "be incomplete. Check 'ssltui status'.",
                file=sys.stderr,
            )
    else:
        try:
            _s3(root).refresh()
        except StorageError as exc:
            raise StorageError(
                f"{exc}\nIf S3 or the passphrase is lost for good, add "
                "--keep-local-copy to continue with the copy on this machine."
            ) from exc
    with storage.locked(root):
        # First: this is what switches the data directory back.
        config.storage_settings_path(root).unlink()
        config.s3_credentials_path(root).unlink(missing_ok=True)
        config.s3_state_path(root).unlink(missing_ok=True)
    print(f"OK the CA at {root} uses local storage again.")
    print(
        f"  The copy in {settings['bucket']}/{settings['prefix']} was not deleted. "
        "Machines that still use it are now separate from this one."
    )
