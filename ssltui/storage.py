"""Where the CA is kept: the storage layer under ca.py.

The data directory always holds a complete, usable copy, so everything that
reads certs reads plain files. A backend decides what else happens around a
change. ``LocalBackend`` (the default) does nothing: the directory is the main
store. ``s3store.S3Backend`` treats the directory as a working copy of a CA kept
in S3: it fetches the latest state before a change and uploads the result.

``storage.json`` in the data directory selects the backend; without it the CA is
local.
"""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import stat
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from pathlib import Path
from typing import Protocol

from ssltui import config
from ssltui.openssl import CAError

REFRESH_INTERVAL_S = 60.0
FLUSH_INTERVAL_S = 15 * 60.0


class StorageError(CAError):
    """The main store cannot be reached or used; nothing was changed."""


class StorageLockedError(StorageError):
    """The main store is encrypted and its passphrase has not been given."""


class WrongPassphraseError(StorageError):
    """The passphrase does not open the CA in the main store."""


class StorageConflictError(StorageError):
    """Another machine changed the CA at the same moment; trying again helps."""


class Backend(Protocol):
    def transaction(self) -> AbstractContextManager[None]:
        """Wrap a change to the CA. Needs :func:`locked`.

        The body starts from the latest state. If it fails, or its result cannot
        be stored, the data directory is put back as it was.
        """

    def refresh(self) -> None:
        """Bring the data directory up to date with the main store."""

    def flush(self) -> None:
        """Store audit events recorded since the last change."""


class LocalBackend:
    """The data directory is the main store."""

    def transaction(self) -> AbstractContextManager[None]:
        return nullcontext()

    def refresh(self) -> None:
        pass

    def flush(self) -> None:
        pass


def load_settings(root: Path) -> dict | None:
    """Return the settings in storage.json, or None for local storage."""
    try:
        settings = json.loads(config.storage_settings_path(root).read_text())
        if settings["backend"] == "s3":
            return settings
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise StorageError(f"Cannot read storage.json: {exc}") from exc
    raise StorageError(f"Unknown storage backend: {settings['backend']!r}")


def is_remote(root: Path) -> bool:
    return config.storage_settings_path(root).exists()


def backend(root: Path) -> Backend:
    # Looked up each time: `ssltui s3 setup` may run while a server is up.
    settings = load_settings(root)
    if settings is None:
        return LocalBackend()
    from ssltui.s3store import S3Backend

    return S3Backend(root, settings)


@contextmanager
def locked(root: Path) -> Iterator[None]:
    """Hold the data directory's change lock, across processes and threads."""
    with open(config.lock_path(root), "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


# ---------------------------------------------------------------------------
# Passphrase
# ---------------------------------------------------------------------------

# Held for the life of the process, so the TUI and the server ask only once.
_passphrases: dict[Path, str] = {}


def set_passphrase(root: Path, passphrase: str | None) -> None:
    if passphrase is None:
        _passphrases.pop(root.resolve(), None)
    else:
        _passphrases[root.resolve()] = passphrase


def get_passphrase(root: Path, settings: dict) -> str:
    """The passphrase entered in this process, or the one in the passphrase file."""
    entered = _passphrases.get(root.resolve())
    if entered is not None:
        return entered
    if settings.get("passphrase_file"):
        return read_passphrase_file(Path(settings["passphrase_file"]))
    raise StorageLockedError(
        "The CA in S3 is encrypted and its passphrase was not given. Run this in "
        "a terminal, or see 'ssltui s3 unattended' for cron jobs."
    )


def read_passphrase_file(path: Path) -> str:
    """Read a passphrase file, refusing one that other users could read."""
    try:
        with open(path, encoding="utf-8") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise StorageError(f"{path} is not a regular file.")
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise StorageError(
                    f"{path} must belong to you and be readable only by you "
                    f"(chmod 600 {path})."
                )
            passphrase = f.read().rstrip("\r\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise StorageError(f"Cannot read the passphrase file: {exc}") from exc
    if not passphrase:
        raise StorageError(f"{path} is empty.")
    return passphrase


# ---------------------------------------------------------------------------
# Long-running processes
# ---------------------------------------------------------------------------


def start_refresher(root: Path) -> None:
    """Follow changes made on other machines while this process runs."""

    def run() -> None:
        flushed = time.monotonic()
        problem = ""
        while True:
            time.sleep(REFRESH_INTERVAL_S)
            try:
                store = backend(root)
                store.refresh()
                if time.monotonic() - flushed >= FLUSH_INTERVAL_S:
                    store.flush()
                    flushed = time.monotonic()
                problem = ""
            except (CAError, OSError, sqlite3.Error) as exc:
                # Keep serving the last known state; report a new problem once.
                if str(exc) != problem and not sys.stderr.isatty():
                    print(f"WARN S3 refresh failed: {exc}", file=sys.stderr)
                problem = str(exc)

    if is_remote(root):
        threading.Thread(target=run, name="storage-refresh", daemon=True).start()
