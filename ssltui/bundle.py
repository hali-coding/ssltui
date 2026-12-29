"""Pack a CA data directory into one archive, and unpack it again."""

from __future__ import annotations

import io
import os
import shutil
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ssltui import config, store
from ssltui.storage import StorageError

# Everything that makes up a CA, with file modes. Settings, credentials, logs and
# lock files belong to one machine and stay out.
_ROOT_FILES = {"ca.key": 0o600, "ca.crt": 0o644, "ca.crl": 0o644, "api_token": 0o600}
_CERT_FILES = {"cert.key": 0o600, "cert.crt": 0o644, "chain.crt": 0o644}
_DB = "ca.db"
_REQUIRED = ("ca.key", "ca.crt", _DB)


def pack(root: Path) -> tuple[bytes, int]:
    """Return the CA in *root* as a tar.gz, and the last event id it contains."""
    buf = io.BytesIO()
    with (
        tempfile.TemporaryDirectory(dir=root, prefix=".pack-") as tmp,
        tarfile.open(fileobj=buf, mode="w:gz") as tar,
    ):
        db = Path(tmp) / _DB
        last_event = store.export_db(root, db)
        _add(tar, _DB, db)
        for name in _ROOT_FILES:
            if (root / name).exists():
                _add(tar, name, root / name)
        for cert_dir in _cert_dirs(root):
            for name in _CERT_FILES:
                if (cert_dir / name).exists():
                    _add(tar, f"certs/{cert_dir.name}/{name}", cert_dir / name)
    return buf.getvalue(), last_event


def unpack(root: Path, data: bytes, after_event_id: int) -> int:
    """Make the CA in *root* match the archive *data*; return its last event id.

    Local events newer than *after_event_id* survive (see ``store.import_db``). If
    anything fails, the CA in *root* stays as it was.
    Unchanged files are left alone: watchers and the server follow their mtimes.
    """
    files = _read(data)
    with tempfile.TemporaryDirectory(dir=root, prefix=".unpack-") as tmp:
        db = Path(tmp) / _DB
        config.write_private(db, files[_DB])
        with _replaced(root, files, Path(tmp)):
            last_event = store.import_db(root, db, after_event_id)
    _remove_other_certs(root, {Path(n).parent.name for n in files if "/" in n})
    return last_event


def unpack_older(root: Path, data: bytes) -> None:
    """Bring back the certs of an earlier archive, keeping the audit history,
    revocations and counters (see ``store.import_older_db``)."""
    files = _read(data)
    for name in ("ca.crl", "api_token"):
        files.pop(name, None)
    with tempfile.TemporaryDirectory(dir=root, prefix=".unpack-") as tmp:
        db = Path(tmp) / _DB
        config.write_private(db, files[_DB])
        with _replaced(root, files, Path(tmp)):
            store.import_older_db(root, db)
    _remove_other_certs(
        root, {config.cert_dir(root, c["cn"]).name for c in store.list_certs(root)}
    )


def _add(tar: tarfile.TarFile, name: str, path: Path) -> None:
    data = path.read_bytes()
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _cert_dirs(root: Path) -> list[Path]:
    base = root / "certs"
    if not base.is_dir():
        return []
    return [d for d in sorted(base.iterdir()) if d.is_dir() and _is_cert_dir(d.name)]


def _is_cert_dir(name: str) -> bool:
    try:
        return config.validate_cn(name) == name and "*" not in name
    except ValueError:
        return False


def _is_allowed(name: str) -> bool:
    if name in _ROOT_FILES or name == _DB:
        return True
    parts = name.split("/")
    return (
        len(parts) == 3
        and parts[0] == "certs"
        and _is_cert_dir(parts[1])
        and parts[2] in _CERT_FILES
    )


def _read(data: bytes) -> dict[str, bytes]:
    """Return the archive's files by name, refusing any that is not expected."""
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar:
                content = tar.extractfile(member) if member.isreg() else None
                if content is None or not _is_allowed(member.name):
                    raise StorageError(f"Unexpected file in snapshot: {member.name!r}")
                files[member.name] = content.read()
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise StorageError(f"Damaged snapshot: {exc}") from exc
    missing = [name for name in _REQUIRED if name not in files]
    if missing:
        raise StorageError(f"Incomplete snapshot, missing: {', '.join(missing)}")
    return files


@contextmanager
def _replaced(root: Path, files: dict[str, bytes], staging: Path) -> Iterator[None]:
    """Put *files* in place, and the old ones back if that or the body fails."""
    (root / "certs").mkdir(mode=0o700, exist_ok=True)
    # Write everything aside first: running out of disk space is then harmless.
    changed: list[tuple[Path, Path, Path]] = []
    for name, data in files.items():
        dest = root / name
        if name == _DB or (dest.exists() and dest.read_bytes() == data):
            continue
        new, old = staging / f"new-{len(changed)}", staging / f"old-{len(changed)}"
        config.write_private(new, data)
        new.chmod({**_ROOT_FILES, **_CERT_FILES}[dest.name])
        if dest.exists():
            shutil.copy2(dest, old)
        changed.append((new, old, dest))

    created: list[Path] = []
    try:
        for new, _, dest in changed:
            if not dest.parent.exists():
                dest.parent.mkdir(mode=0o700)
                created.append(dest.parent)
            os.replace(new, dest)
        yield
    except BaseException:
        for _, old, dest in changed:
            if old.exists():
                os.replace(old, dest)
            else:
                dest.unlink(missing_ok=True)
        for folder in created:
            folder.rmdir()
        raise


def _remove_other_certs(root: Path, keep: set[str]) -> None:
    for cert_dir in _cert_dirs(root):
        if cert_dir.name not in keep:
            shutil.rmtree(cert_dir)
