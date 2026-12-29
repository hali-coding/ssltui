"""S3 as the main store.

Runs against an in-memory server by default. To use a real service, set
SSLTUI_TEST_S3_ENDPOINT, SSLTUI_TEST_S3_BUCKET, AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY. Every test uses its own random prefix and removes it.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path

import pytest
from textual.pilot import Pilot
from textual.widgets import Checkbox, Input, Static

import fake_s3
from ssltui import (
    bundle,
    ca,
    config,
    renewal,
    s3_setup,
    s3store,
    storage,
    store,
    tui,
    vault,
)
from ssltui.s3 import S3Client, S3ConditionError, S3Error, S3NotFoundError
from ssltui.storage import StorageError, StorageLockedError, WrongPassphraseError

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="requires openssl on PATH"
)

PASSPHRASE = "correct horse battery"


@pytest.fixture(scope="session")
def service() -> Iterator[dict[str, str]]:
    endpoint = os.environ.get("SSLTUI_TEST_S3_ENDPOINT")
    if endpoint:
        yield {
            "endpoint": endpoint,
            "bucket": os.environ["SSLTUI_TEST_S3_BUCKET"],
            "access_key_id": os.environ["AWS_ACCESS_KEY_ID"],
            "secret_access_key": os.environ["AWS_SECRET_ACCESS_KEY"],
        }
        return
    with fake_s3.serve() as url:
        yield {
            "endpoint": url,
            "bucket": "test",
            "access_key_id": "test",
            "secret_access_key": "test",
        }


class Remote:
    """One CA's place in the bucket, and the machines that use it."""

    def __init__(self, service: dict[str, str], tmp: Path) -> None:
        self.prefix = f"ssltui-test/{secrets.token_hex(8)}"
        self.service = service
        self.tmp = tmp
        self.client = S3Client(region="auto", **service)
        self.passphrase_file = tmp / "passphrase"
        config.write_private(self.passphrase_file, PASSPHRASE.encode() + b"\n")

    def cli(self, root: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "ssltui", "--dir", str(root), *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            env={
                **os.environ,
                "AWS_ACCESS_KEY_ID": self.service["access_key_id"],
                "AWS_SECRET_ACCESS_KEY": self.service["secret_access_key"],
            },
        )

    def setup(self, root: Path, *extra: str) -> subprocess.CompletedProcess[str]:
        if not extra:
            extra = ("--passphrase-file", str(self.passphrase_file))
        return self.cli(
            root,
            *("s3", "setup", "--prefix", self.prefix),
            *("--endpoint", self.service["endpoint"]),
            *("--bucket", self.service["bucket"]),
            *extra,
        )

    def machine(self, name: str, *extra: str) -> Path:
        """A data directory joined to this CA; the first one creates it."""
        root = self.tmp / name
        if not self.keys():
            ca.init_ca(root)
        result = self.setup(root, *extra)
        assert result.returncode == 0, result.stderr
        return root

    def keys(self) -> list[str]:
        return self.client.list(self.prefix + "/")

    def head(self) -> dict:
        return json.loads(self.client.get(f"{self.prefix}/head.json")[0])


@pytest.fixture
def remote(service: dict[str, str], tmp_path: Path) -> Iterator[Remote]:
    r = Remote(service, tmp_path)
    try:
        yield r
    finally:
        for key in r.keys():
            r.client.delete(key)


def _cns(root: Path) -> list[str]:
    return [c["cn"] for c in store.list_certs(root)]


def _files(root: Path) -> dict[str, bytes]:
    names = [root / n for n in ("ca.key", "ca.crt", "ca.crl", "api_token")]
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in [*names, *(root / "certs").glob("*/*")]
    }


def _break_puts(
    monkeypatch: pytest.MonkeyPatch, ending: str, after: bool = False
) -> None:
    """Make PUTs of matching keys fail, before or after they reach the server."""
    real = S3Client._send

    def send(self, method, key, query, data, headers):  # type: ignore[no-untyped-def]
        hit = method == "PUT" and ending in key
        if hit and not after:
            raise S3Error("connection reset")
        answer = real(self, method, key, query, data, headers)
        if hit:
            raise S3Error("connection reset")
        return answer

    monkeypatch.setattr(S3Client, "_send", send)
    monkeypatch.setattr("ssltui.s3.time.sleep", lambda _: None)


def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def send(self, *args):  # type: ignore[no-untyped-def]
        raise S3Error("cannot reach the server")

    monkeypatch.setattr(S3Client, "_send", send)
    monkeypatch.setattr("ssltui.s3.time.sleep", lambda _: None)


# --- Client -----------------------------------------------------------------


def test_client_round_trip_and_conditions(remote: Remote) -> None:
    client, key = remote.client, f"{remote.prefix}/a b+c~é.txt"
    with pytest.raises(S3NotFoundError):
        client.get(key)
    client.put(key, b"one", if_absent=True)
    with pytest.raises(S3ConditionError):
        client.put(key, b"two", if_absent=True)
    data, etag = client.get(key)
    assert data == b"one"
    client.put(key, b"two", if_match=etag)
    with pytest.raises(S3ConditionError):
        client.put(key, b"three", if_match=etag)
    assert client.get(key)[0] == b"two"
    assert client.list(remote.prefix + "/") == [key]
    client.delete(key)
    assert remote.keys() == []


# --- Encryption -------------------------------------------------------------


def test_vault_detects_changes_and_mixups() -> None:
    key = vault.new_key()
    blob = vault.encrypt(key, "a", b"secret" * 1000)
    assert b"secret" not in blob
    assert vault.decrypt(key, "a", blob) == b"secret" * 1000
    assert vault.encrypt(key, "a", b"x") != vault.encrypt(key, "a", b"x")
    flipped = blob[:-1] + bytes([blob[-1] ^ 1])
    for args in (
        (key, "a", flipped),
        (key, "b", blob),
        (vault.new_key(), "a", blob),
        (key, "a", b""),
    ):
        with pytest.raises(vault.VaultError):
            vault.decrypt(*args)


def test_vault_limits_the_cost_a_record_can_ask_for() -> None:
    record = vault.wrap_key(vault.new_key(), PASSPHRASE)
    for change in ({"n": 2**30}, {"n": 2**20, "r": 16}, {"r": 0}, {"p": 100}):
        with pytest.raises(vault.VaultError, match="key derivation"):
            vault.unwrap_key({**record, **change}, PASSPHRASE)
    # Twice today's cost is allowed: this gets as far as trying the key.
    with pytest.raises(vault.VaultError) as error:
        vault.unwrap_key({**record, "n": 2**18}, PASSPHRASE)
    assert "key derivation" not in str(error.value)


def test_the_secret_is_not_on_the_openssl_command_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key, seen = vault.new_key(), []
    real = subprocess.run

    def run(cmd, **kwargs):  # type: ignore[no-untyped-def]
        seen.append((cmd, kwargs.get("env")))
        return real(cmd, **kwargs)

    monkeypatch.setattr("ssltui.openssl.subprocess.run", run)
    vault.encrypt(key, "a", b"data")
    assert seen[0][0][-1].startswith("fd:")
    assert vault._subkey(key, "enc").hex() not in " ".join(seen[0][0])
    assert seen[0][1] is None


def test_bucket_holds_nothing_readable(remote: Remote) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "hidden-name.local")
    token = config.api_token_path(root).read_bytes()
    for key in remote.keys():
        data = remote.client.get(key)[0]
        assert "hidden-name" not in key
        for text in (b"hidden-name", b"PRIVATE KEY", token, PASSPHRASE.encode()):
            assert text not in data
        assert not data.startswith(b"\x1f\x8b")  # gzip


# --- Sharing one CA ----------------------------------------------------------


def test_second_machine_gets_everything(remote: Remote) -> None:
    a = remote.machine("a")
    ca.issue_cert(a, "one.local")
    b = remote.machine("b")

    assert _files(a) == _files(b)
    entry = store.get_cert(b, "one.local")
    assert entry is not None
    assert entry["key"] == str(b / "certs" / "one.local" / "cert.key")
    for path in (b / "ca.key", Path(entry["key"]), config.s3_credentials_path(b)):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((b / "certs" / "one.local").stat().st_mode) == 0o700

    # Changes travel both ways, and serials never repeat.
    ca.issue_cert(b, "two.local")
    ca.revoke_cert(a, "one.local")
    storage.backend(b).refresh()
    assert _cns(a) == _cns(b) == ["two.local"]
    assert not (b / "certs" / "one.local").exists()
    third = ca.issue_cert(b, "three.local")
    second = store.get_cert(b, "two.local")
    assert second is not None and third["serial"] != second["serial"]
    assert [e["type"] for e in store.list_events(b)] == [
        *("issue", "issue", "revoke", "issue")
    ]


def test_unchanged_files_are_not_rewritten(remote: Remote) -> None:
    a = remote.machine("a")
    ca.issue_cert(a, "one.local")
    b = remote.machine("b")
    before = config.cert_file(b, "one.local", "cert.key").stat().st_mtime_ns
    ca.issue_cert(a, "two.local")
    storage.backend(b).refresh()
    assert config.cert_file(b, "one.local", "cert.key").stat().st_mtime_ns == before


def test_simultaneous_change_loses_cleanly(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    before = _files(b)
    real, raced = s3store.S3Backend._put_head, []

    def put_head(self, *args):  # type: ignore[no-untyped-def]
        if self.root == b and not raced:
            raced.append(True)
            ca.issue_cert(a, "winner.local")
        return real(self, *args)

    monkeypatch.setattr(s3store.S3Backend, "_put_head", put_head)
    with pytest.raises(StorageError, match="same moment"):
        ca.issue_cert(b, "loser.local")
    assert _files(b) == before
    assert _cns(b) == []
    ca.issue_cert(b, "loser.local")
    assert _cns(b) == ["loser.local", "winner.local"]


def test_two_cron_jobs_renew_a_cert_once(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(a, "renewed.local")
    ca.issue_cert(a, "revoked.local")
    storage.backend(b).refresh()
    due = store.list_certs(b)
    ca.renew_cert(a, "renewed.local")
    ca.revoke_cert(a, "revoked.local")
    head = remote.head()
    monkeypatch.setattr(renewal, "certs_expiring_within", lambda *_: due)
    assert renewal.renew_all(b) == [
        ("renewed.local", True, "already renewed"),
        ("revoked.local", True, "no longer exists"),
    ]
    assert remote.head() == head


def test_renewal_retries_after_a_conflict(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(b, "due.local")
    real, raced = s3store.S3Backend._put_head, []

    def put_head(self, *args):  # type: ignore[no-untyped-def]
        if self.root == b and not raced:
            raced.append(True)
            ca.issue_cert(a, "other.local")
        return real(self, *args)

    monkeypatch.setattr(s3store.S3Backend, "_put_head", put_head)
    results = renewal.renew_all(b, threshold_days=9999)
    assert ("due.local", True, "renewed") in results
    assert raced and _cns(b) == ["due.local", "other.local"]


# --- Failures ----------------------------------------------------------------


@pytest.mark.parametrize("ending", ["/snapshots/", "/head.json"])
@pytest.mark.parametrize("change", ["issue", "renew", "revoke"])
def test_failed_upload_undoes_the_change(
    remote: Remote, monkeypatch: pytest.MonkeyPatch, ending: str, change: str
) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "a.local")
    files, certs = _files(root), store.list_certs(root)
    events, head = store.list_events(root), remote.head()

    with monkeypatch.context() as m:
        _break_puts(m, ending)
        with pytest.raises(StorageError):
            {
                "issue": lambda: ca.issue_cert(root, "b.local"),
                "renew": lambda: ca.renew_cert(root, "a.local"),
                "revoke": lambda: ca.revoke_cert(root, "a.local"),
            }[change]()
    assert (_files(root), store.list_certs(root)) == (files, certs)
    assert store.list_events(root) == events
    assert store.list_revoked(root) == []
    assert remote.head() == head

    ca.issue_cert(root, "c.local")
    assert _cns(root) == ["a.local", "c.local"]


def test_lost_answer_still_counts_as_stored(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    with monkeypatch.context() as m:
        _break_puts(m, "/", after=True)
        ca.issue_cert(a, "a.local")
    storage.backend(b).refresh()
    assert _cns(a) == _cns(b) == ["a.local"]


def test_lost_answer_followed_by_another_change(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    real, raced = S3Client.put, []

    def put(self, key, data, **conditions):  # type: ignore[no-untyped-def]
        real(self, key, data, **conditions)
        if key.endswith("head.json") and not raced:
            raced.append(True)
            ca.issue_cert(b, "b.local")
            raise S3ConditionError("a retry met our own write", 412)

    monkeypatch.setattr(S3Client, "put", put)
    ca.issue_cert(a, "a.local")
    storage.backend(a).refresh()
    assert _cns(a) == _cns(b) == ["a.local", "b.local"]


def test_interrupted_change_is_dropped(remote: Remote) -> None:
    root = remote.machine("a")
    backend = storage.backend(root)
    assert isinstance(backend, s3store.S3Backend)
    # What a killed process leaves behind: a local change, never uploaded.
    state = json.loads(config.s3_state_path(root).read_text())
    settings = config.storage_settings_path(root)
    aside = settings.rename(root / "aside")
    ca.issue_cert(root, "ghost.local")
    aside.rename(settings)
    config.write_json_private(config.s3_state_path(root), {**state, "clean": False})

    storage.backend(root).refresh()
    assert _cns(root) == []
    assert not (root / "certs" / "ghost.local").exists()
    assert store.list_events(root) == []


def test_offline_reads_work_and_changes_are_refused(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "a.local")
    files = _files(root)
    _offline(monkeypatch)
    for change in (
        lambda: ca.issue_cert(root, "b.local"),
        lambda: ca.renew_cert(root, "a.local"),
        lambda: ca.revoke_cert(root, "a.local"),
        lambda: ca.generate_crl(root),
    ):
        with pytest.raises(StorageError, match="not available"):
            change()
    assert _files(root) == files
    results = renewal.renew_all(root, threshold_days=9999)
    assert [ok for _, ok, _ in results] == [False]


def test_cli_reads_offline_with_a_warning(remote: Remote) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "a.local")
    path = config.storage_settings_path(root)
    settings = json.loads(path.read_text())
    config.write_json_private(path, {**settings, "endpoint": "http://127.0.0.1:9"})
    result = remote.cli(root, "status")
    assert result.returncode == 0
    assert "a.local" in result.stdout
    assert "using the local copy" in result.stderr
    result = remote.cli(root, "issue", "--cn", "b.local")
    assert result.returncode == 1
    assert "not available" in result.stderr


@pytest.mark.parametrize("failure", ["file", "database"])
def test_failed_fetch_leaves_the_old_copy_whole(
    remote: Remote, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(a, "one.local")
    storage.backend(b).refresh()
    before, certs = _files(b), store.list_certs(b)
    ca.renew_cert(a, "one.local")
    ca.issue_cert(a, "two.local")

    with monkeypatch.context() as m:
        if failure == "file":
            real = os.replace

            def replace(src, dst):  # type: ignore[no-untyped-def]
                if str(dst).endswith("two.local/cert.crt"):
                    raise OSError("disk full")
                real(src, dst)

            m.setattr("ssltui.bundle.os.replace", replace)
        else:

            def import_db(*args: object) -> int:
                raise sqlite3.OperationalError("disk full")

            m.setattr(store, "import_db", import_db)
        with pytest.raises(StorageError, match="disk full"):
            storage.backend(b).refresh()
    assert (_files(b), store.list_certs(b)) == (before, certs)
    assert not (b / "certs" / "two.local").exists()
    storage.backend(b).refresh()
    assert _files(b) == _files(a)


# --- A hostile or damaged bucket ----------------------------------------------


def test_unencrypted_ca_is_not_accepted_in_its_place(remote: Remote) -> None:
    root = remote.machine("a")
    head = remote.head()
    del head["encryption"], head["mac"]
    remote.client.put(f"{remote.prefix}/head.json", json.dumps(head).encode())
    with pytest.raises(StorageError, match="not encrypted"):
        ca.issue_cert(root, "a.local")


def test_changed_head_and_snapshot_are_refused(remote: Remote) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(a, "a.local")
    key, head = f"{remote.prefix}/head.json", remote.head()

    remote.client.put(key, json.dumps({**head, "generation": 99}).encode())
    with pytest.raises(StorageError, match="changed by someone else"):
        storage.backend(b).refresh()

    remote.client.put(key, json.dumps(head).encode())
    remote.client.put(f"{remote.prefix}/{head['snapshot']}", b"junk")
    with pytest.raises(StorageError, match="damaged"):
        storage.backend(b).refresh()
    assert _cns(b) == []


def test_old_state_put_back_is_refused(remote: Remote) -> None:
    root = remote.machine("a")
    old = remote.client.get(f"{remote.prefix}/head.json")[0]
    ca.issue_cert(root, "a.local")
    remote.client.put(f"{remote.prefix}/head.json", old)
    with pytest.raises(StorageError, match="older than the copy"):
        ca.issue_cert(root, "b.local")
    assert _cns(root) == ["a.local"]


def test_snapshot_with_unexpected_paths_is_refused(tmp_path: Path) -> None:
    import io
    import tarfile

    for name in ("../evil", "/etc/evil", "certs/../ca.key", "certs/a/b/cert.key"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            tar.addfile(tarfile.TarInfo(name))
        with pytest.raises(StorageError, match="Unexpected file"):
            bundle.unpack(tmp_path, buf.getvalue(), 0)


# --- Passphrase ----------------------------------------------------------------


def _forget_passphrase(root: Path) -> None:
    s3store._data_keys.pop(root.resolve(), None)
    storage.set_passphrase(root, None)
    path = config.storage_settings_path(root)
    settings = json.loads(path.read_text())
    settings.pop("passphrase_file", None)
    config.write_json_private(path, settings)


def test_without_the_passphrase_only_reading_works(remote: Remote) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "a.local")
    _forget_passphrase(root)
    with pytest.raises(StorageLockedError):
        ca.issue_cert(root, "b.local")
    assert remote.cli(root, "status").returncode == 0
    # Cron: nothing due is fine, a due cert is a visible failure.
    assert remote.cli(root, "renew").returncode == 0
    result = remote.cli(root, "renew", "--threshold", "9999")
    assert result.returncode == 1
    assert "passphrase" in result.stdout + result.stderr

    storage.set_passphrase(root, "not the passphrase")
    with pytest.raises(WrongPassphraseError):
        ca.issue_cert(root, "b.local")
    storage.set_passphrase(root, PASSPHRASE)
    ca.issue_cert(root, "b.local")


def test_unattended_renewal_is_opt_in(remote: Remote) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "a.local")
    _forget_passphrase(root)

    file = str(remote.passphrase_file)
    remote.passphrase_file.chmod(0o640)
    result = remote.cli(root, "s3", "unattended", "--passphrase-file", file)
    assert result.returncode == 1 and "only by you" in result.stderr
    remote.passphrase_file.chmod(0o600)
    result = remote.cli(root, "s3", "unattended", "--passphrase-file", file)
    assert result.returncode == 0, result.stderr
    result = remote.cli(root, "renew", "--threshold", "9999")
    assert "OK a.local" in result.stdout, result.stderr

    assert remote.cli(root, "s3", "unattended", "--off").returncode == 0
    assert remote.cli(root, "renew", "--threshold", "9999").returncode == 1


def test_change_passphrase(remote: Remote, tmp_path: Path) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    snapshots = remote.head()["history"]
    new = tmp_path / "new"
    config.write_private(new, b"another good passphrase")
    result = remote.cli(a, "s3", "passphrase", "--new-passphrase-file", str(new))
    assert result.returncode == 0, result.stderr
    assert remote.head()["history"] == snapshots
    assert remote.cli(a, "issue", "--cn", "a.local").returncode == 0
    result = remote.cli(b, "issue", "--cn", "b.local")
    assert result.returncode == 1 and "Wrong passphrase" in result.stderr


def test_passphrase_change_that_lost_a_race_is_reported(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    real, raced = S3Client.put, []

    def put(self, key, data, **conditions):  # type: ignore[no-untyped-def]
        if key.endswith("head.json") and not raced:
            raced.append(True)
            ca.issue_cert(b, "b.local")
        real(self, key, data, **conditions)

    backend = storage.backend(a)
    assert isinstance(backend, s3store.S3Backend)
    monkeypatch.setattr(S3Client, "put", put)
    with pytest.raises(StorageError, match="same moment"):
        backend.change_passphrase("another good passphrase")
    assert vault.unwrap_key(remote.head()["encryption"], PASSPHRASE)
    backend.change_passphrase("another good passphrase")
    assert vault.unwrap_key(remote.head()["encryption"], "another good passphrase")


def test_change_followed_by_a_passphrase_change_counts_as_stored(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    other = storage.backend(b)
    assert isinstance(other, s3store.S3Backend)
    real, raced = S3Client.put, []

    def put(self, key, data, **conditions):  # type: ignore[no-untyped-def]
        real(self, key, data, **conditions)
        if key.endswith("head.json") and not raced:
            raced.append(True)
            other.change_passphrase("another good passphrase")
            raise S3ConditionError("a retry met our own write", 412)

    monkeypatch.setattr(S3Client, "put", put)
    ca.issue_cert(a, "a.local")
    assert _cns(a) == ["a.local"]


# --- Setup, disable, unencrypted ------------------------------------------------


def test_encryption_is_on_unless_turned_off(remote: Remote, tmp_path: Path) -> None:
    root = tmp_path / "a"
    ca.init_ca(root)
    result = remote.setup(root, "--region", "auto")
    assert result.returncode == 1 and "passphrase is required" in result.stderr
    assert not storage.is_remote(root)
    assert remote.keys() == []

    result = remote.setup(root, "--no-encryption")
    assert result.returncode == 0
    assert "WARNING: encryption is off" in result.stderr
    ca.issue_cert(root, "a.local")

    result = remote.setup(tmp_path / "b")
    assert result.returncode == 1 and "not encrypted" in result.stderr
    b = remote.machine("b", "--no-encryption")
    assert _files(root) == _files(b)


def test_setup_never_merges_two_cas(remote: Remote, tmp_path: Path) -> None:
    remote.machine("a")
    other = tmp_path / "other"
    ca.init_ca(other)
    files = _files(other)
    result = remote.setup(other)
    assert result.returncode == 1 and "hold a CA" in result.stderr
    assert _files(other) == files
    assert not storage.is_remote(other)


@pytest.mark.parametrize("name", ["a", "b"])
def test_setup_can_be_repeated_if_saving_the_settings_failed(
    remote: Remote, tmp_path: Path, name: str
) -> None:
    """Both for the machine that uploads the CA (a) and one that joins (b)."""
    remote.machine("a")
    root = remote.machine(name) if name != "a" else tmp_path / "a"
    # What a failure at the last step leaves: all stored, but still local.
    config.storage_settings_path(root).unlink()
    config.s3_credentials_path(root).unlink()
    ca.issue_cert(root, "meanwhile.local")
    result = remote.setup(root)
    assert result.returncode == 0, result.stderr
    ca.issue_cert(root, "after.local")
    assert _cns(remote.machine("c")) == ["after.local", "meanwhile.local"]


@pytest.mark.parametrize("failure", ["contact lost", "disk full"])
def test_setup_can_be_repeated_if_it_stopped_right_after_the_upload(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    root = tmp_path / "a"
    ca.init_ca(root)
    settings = {
        **{k: remote.service[k] for k in ("endpoint", "bucket")},
        "region": "auto",
        "prefix": remote.prefix,
        "encrypted": True,
        "passphrase_file": str(remote.passphrase_file),
    }
    backend = s3store.S3Backend(root, settings, remote.service)
    real_put, real_get, real_save = S3Client.put, S3Client.get, backend._save_state
    stored: list[bool] = []

    def put(self, key, data, **conditions):  # type: ignore[no-untyped-def]
        real_put(self, key, data, **conditions)
        if key.endswith("head.json"):
            stored.append(True)
            if failure == "contact lost":
                raise S3Error("connection reset")

    def get(self, key):  # type: ignore[no-untyped-def]
        if stored:
            raise S3Error("connection reset")
        return real_get(self, key)

    def save(state: s3store.State) -> None:
        if stored:
            raise OSError("disk full")
        real_save(state)

    with monkeypatch.context() as m:
        m.setattr(S3Client, "put", put)
        m.setattr(S3Client, "get", get)
        m.setattr(backend, "_save_state", save)
        with pytest.raises((StorageError, OSError)), storage.locked(root):
            backend.create()
    assert stored and not storage.is_remote(root)
    result = remote.setup(root)
    assert result.returncode == 0, result.stderr
    ca.issue_cert(root, "after.local")
    assert _cns(remote.machine("b")) == ["after.local"]


def test_setup_does_not_resume_after_another_change(
    remote: Remote, tmp_path: Path
) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    config.storage_settings_path(b).unlink()
    ca.issue_cert(b, "b.local")
    ca.issue_cert(a, "a.local")
    result = remote.setup(b)
    assert result.returncode == 1 and "hold a CA" in result.stderr


def test_joining_also_checks_conditional_writes(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ssltui.__main__ import main

    remote.machine("a")
    real = S3Client.put
    monkeypatch.setattr(S3Client, "put", lambda self, k, d, **_: real(self, k, d))
    monkeypatch.setattr(config, "_override_dir", None)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", remote.service["access_key_id"])
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", remote.service["secret_access_key"])
    b = tmp_path / "b"
    with pytest.raises(SystemExit) as error:
        main(
            [
                *("--dir", str(b), "s3", "setup", "--prefix", remote.prefix),
                *("--endpoint", remote.service["endpoint"]),
                *("--bucket", remote.service["bucket"]),
                *("--passphrase-file", str(remote.passphrase_file)),
            ]
        )
    assert error.value.code == 1
    assert not storage.is_remote(b) and not (b / "ca.key").exists()


def test_setup_refuses_a_service_without_conditional_writes(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = remote.machine("a")
    backend = storage.backend(root)
    assert isinstance(backend, s3store.S3Backend)
    backend.check_conditional_writes()
    real = S3Client.put
    monkeypatch.setattr(S3Client, "put", lambda self, k, d, **_: real(self, k, d))
    with pytest.raises(StorageError, match="ignores conditional writes"):
        backend.check_conditional_writes()
    assert not [k for k in remote.keys() if "probe" in k]


def test_disable_returns_to_local(remote: Remote) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(a, "a.local")
    result = remote.cli(b, "s3", "disable")
    assert result.returncode == 0, result.stderr
    assert not list(b.glob("s3_*")) and not storage.is_remote(b)
    head = remote.head()
    ca.issue_cert(b, "b.local")
    assert _cns(b) == ["a.local", "b.local"]
    assert remote.head() == head


@pytest.mark.parametrize("lost", ["bucket", "passphrase"])
def test_disable_when_s3_or_the_passphrase_is_lost(remote: Remote, lost: str) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(a, "newer.local")
    if lost == "bucket":
        path = config.storage_settings_path(b)
        settings = json.loads(path.read_text())
        config.write_json_private(path, {**settings, "endpoint": "http://127.0.0.1:9"})
    else:
        _forget_passphrase(b)
    result = remote.cli(b, "s3", "disable")
    assert result.returncode == 1 and "--keep-local-copy" in result.stderr
    assert storage.is_remote(b)
    result = remote.cli(b, "s3", "disable", "--keep-local-copy")
    assert result.returncode == 0 and "WARNING" in result.stderr
    ca.issue_cert(b, "local.local")
    assert _cns(b) == ["local.local"]


def test_credentials_stay_out_of_tracebacks() -> None:
    client = S3Client("https://x", "b", "auto", "id", "very-secret")
    assert "very-secret" not in repr(client)


def test_new_ca_is_refused_while_in_s3(remote: Remote) -> None:
    root = remote.machine("a")
    (root / "ca.key").unlink()
    (root / "ca.crt").unlink()
    with pytest.raises(ca.CAError, match="s3 disable"):
        ca.init_ca(root)


# --- Audit events, snapshots -------------------------------------------------


def test_events_recorded_between_changes_are_kept(remote: Remote) -> None:
    a, b = remote.machine("a"), remote.machine("b")
    ca.issue_cert(a, "a.local")
    store.add_event(b, "key_download", cn="x", method="tui")
    storage.backend(b).refresh()
    assert [e["type"] for e in store.list_events(b)] == ["issue", "key_download"]
    storage.backend(b).flush()
    storage.backend(a).refresh()
    assert [e["type"] for e in store.list_events(a)] == ["issue", "key_download"]
    storage.backend(a).flush()  # nothing pending: no new snapshot
    assert remote.head()["generation"] == 3


def test_restore_brings_certs_back_but_not_revoked_ones(remote: Remote) -> None:
    root = remote.machine("a")
    ca.issue_cert(root, "keep.local")
    ca.issue_cert(root, "revoked.local")
    ca.revoke_cert(root, "revoked.local")
    old = store.get_cert(root, "keep.local")
    new = ca.renew_cert(root, "keep.local")

    result = remote.cli(root, "s3", "restore", "3")
    assert result.returncode == 0, result.stderr
    assert store.get_cert(root, "keep.local") == old
    assert _cns(root) == ["keep.local"]
    assert not (root / "certs" / "revoked.local").exists()
    assert len(store.list_revoked(root)) == 1
    assert store.list_events(root)[-1]["type"] == "restore"
    after = ca.issue_cert(root, "after.local")
    assert int(after["serial"], 16) > int(new["serial"], 16)
    assert remote.cli(root, "s3", "restore", "999").returncode == 1


def test_old_snapshots_are_pruned(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(s3store, "KEEP_LATEST", 2)
    root = remote.machine("a")
    for _ in range(4):
        ca.generate_crl(root)
    kept = [e["generation"] for e in remote.head()["history"]]
    assert kept == [4, 5]
    assert len(remote.keys()) == 3


def test_one_snapshot_per_day_outlives_a_burst() -> None:
    days = [f"2026-01-{d:02d}T03:00:00+00:00" for d in range(1, 31)]
    burst = ["2026-01-31T03:00:00+00:00"] * 20
    history = [{"created": c, "generation": i} for i, c in enumerate(days + burst)]
    kept = [e["generation"] for e in s3store._to_keep(history)]
    assert kept == [*range(17, 30), *range(40, 50)]


def test_damaged_database_is_not_uploaded(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = remote.machine("a")
    head = remote.head()

    def export(*args: object) -> int:
        raise sqlite3.DatabaseError("ca.db is damaged")

    with monkeypatch.context() as m:
        real: Callable = store.export_db
        calls: list[int] = []

        def second_fails(*args):  # type: ignore[no-untyped-def]
            calls.append(1)
            return real(*args) if len(calls) == 1 else export()

        m.setattr(store, "export_db", second_fails)
        with pytest.raises(StorageError, match="damaged"):
            ca.issue_cert(root, "a.local")
    assert remote.head() == head


# --- API ------------------------------------------------------------------------


@pytest.mark.skipif(
    importlib.util.find_spec("flask") is None, reason="requires the api extra"
)
def test_api_answers_503_when_s3_is_away(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ssltui.api import create_app

    root = remote.machine("a")
    ca.issue_cert(root, "a.local")
    client = create_app(root, "token").test_client()
    auth = {"Authorization": "Bearer token"}
    _offline(monkeypatch)
    for path, body in (
        ("/api/v1/certs", {"cn": "b.local"}),
        ("/api/v1/certs/a.local/renew", None),
    ):
        response = client.post(path, json=body, headers=auth)
        assert response.status_code == 503, response.json
    assert client.get("/api/v1/certs", headers=auth).status_code == 200


def test_local_storage_is_the_default(tmp_path: Path) -> None:
    root = tmp_path / "ca"
    ca.init_ca(root)
    ca.issue_cert(root, "a.local")
    assert isinstance(storage.backend(root), storage.LocalBackend)
    assert not list(root.glob("s3_*")) and not storage.is_remote(root)


# --- The init dialog --------------------------------------------------------


class Dialog:
    """The TUI's init dialog, driven by keys, on an empty data directory."""

    def __init__(self, pilot: Pilot, remote: Remote) -> None:
        self.pilot = pilot
        self.remote = remote

    @property
    def screen(self) -> tui.InitCAScreen:
        assert isinstance(self.pilot.app.screen, tui.InitCAScreen)
        return self.pilot.app.screen

    @property
    def is_open(self) -> bool:
        return isinstance(self.pilot.app.screen, tui.InitCAScreen)

    @property
    def error(self) -> str:
        return str(self.screen.query_one("#error", Static).content)

    async def fill(self, **values: str) -> None:
        for field, value in values.items():
            self.screen.query_one(f"#{field}", Input).value = value
        await self.pilot.pause()

    async def enter(self) -> None:
        """Press Enter, and wait for the request it starts."""
        await self.pilot.press("enter")
        await self.pilot.app.workers.wait_for_complete()
        await self.pilot.pause()

    async def test(self, **changes: str) -> None:
        """Choose S3, fill in working settings except for *changes*, and test."""
        if self.screen._step == "local":
            await self.pilot.press("down", "enter")
            await self.pilot.pause()
        assert self.screen._step == "s3"
        service = self.remote.service
        await self.fill(
            **{
                "s3_endpoint": service["endpoint"],
                "s3_bucket": service["bucket"],
                "s3_prefix": self.remote.prefix,
                "s3_region": "auto",
                "s3_key_id": service["access_key_id"],
                "s3_secret": service["secret_access_key"],
                **changes,
            }
        )
        self.screen.query_one("#s3_endpoint").focus()
        await self.enter()


def _in_dialog(
    remote: Remote,
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    steps: Callable[[Dialog], Coroutine],
) -> None:
    monkeypatch.setattr(config, "_override_dir", root)

    async def run() -> None:
        app = tui.SSLTuiApp()
        async with app.run_test(size=(100, 24)) as pilot:
            await pilot.press("i")
            await pilot.pause()
            await steps(Dialog(pilot, remote))

    asyncio.run(run())


def _fail(*args: object) -> None:
    raise S3Error("connection reset")


def _leftovers(root: Path) -> list[str]:
    return sorted(p.name for p in root.iterdir() if p.name != ".lock")


def test_dialog_creates_locally_by_default(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a"

    async def steps(dialog: Dialog) -> None:
        await dialog.enter()
        assert not dialog.is_open

    _in_dialog(remote, root, monkeypatch, steps)
    assert config.ca_cert_path(root).exists()
    assert not storage.is_remote(root)


def test_dialog_never_creates_locally_once_s3_is_chosen(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a"

    async def steps(dialog: Dialog) -> None:
        # Two quick Enters: the second comes before the dialog has moved on.
        await dialog.pilot.press("down")
        dialog.screen.action_create()
        dialog.screen.action_create()
        await dialog.pilot.pause()
        assert dialog.screen._step == "s3"

    _in_dialog(remote, root, monkeypatch, steps)
    assert not root.exists()


def test_dialog_creates_in_s3(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a"

    async def steps(dialog: Dialog) -> None:
        await dialog.test()
        assert dialog.screen._step == "new"
        assert not root.exists()
        assert remote.keys() == []  # the test cleaned up after itself

        await dialog.fill(passphrase="short", passphrase2="short")
        await dialog.enter()
        assert "at least 12" in dialog.error
        await dialog.fill(passphrase=PASSPHRASE, passphrase2="something else")
        await dialog.enter()
        assert "differ" in dialog.error
        await dialog.fill(passphrase2=PASSPHRASE, server_fqdn="x.dev", name_suffix="y")
        await dialog.enter()
        assert "x.dev" in dialog.error
        assert _leftovers(root) == []
        assert remote.keys() == []

        await dialog.fill(server_fqdn="ca.local", name_suffix=".local")
        await dialog.enter()
        assert not dialog.is_open
        # The same process can go on to issue certs.
        ca.issue_cert(root, "app.local")

    _in_dialog(remote, root, monkeypatch, steps)
    assert (root / "storage.json").exists()
    assert (config.s3_credentials_path(root).stat().st_mode & 0o777) == 0o600
    assert (config.ca_key_path(root).stat().st_mode & 0o777) == 0o600
    assert ((root / "certs").stat().st_mode & 0o777) == 0o700
    assert "encryption" in remote.head()
    other = remote.machine("b")
    assert _cns(other) == ["app.local", "ca.local"]
    assert _files(other) == _files(root)


def test_dialog_creates_unencrypted_only_when_told_to(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def steps(dialog: Dialog) -> None:
        await dialog.test()
        dialog.screen.query_one("#encrypt", Checkbox).focus()
        await dialog.pilot.press("space")
        await dialog.pilot.pause()
        assert "anyone who can read" in dialog.error
        await dialog.enter()
        assert not dialog.is_open

    _in_dialog(remote, tmp_path / "a", monkeypatch, steps)
    assert "encryption" not in remote.head()


def test_dialog_joins_the_ca_in_the_bucket(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = remote.machine("a")
    ca.issue_cert(first, "app.local")
    root = tmp_path / "b"

    async def steps(dialog: Dialog) -> None:
        await dialog.test()
        assert dialog.screen._step == "join"
        assert not dialog.screen.query_one("#ca-fields").display
        await dialog.fill(passphrase="not the passphrase")
        await dialog.enter()
        assert "Wrong passphrase" in dialog.error
        assert _leftovers(root) == []
        await dialog.fill(passphrase=PASSPHRASE)
        await dialog.enter()
        assert not dialog.is_open
        ca.issue_cert(root, "second.local")

    _in_dialog(remote, root, monkeypatch, steps)
    storage.backend(first).refresh()
    assert _files(first) == _files(root)
    assert _cns(first) == ["app.local", "second.local"]


def test_dialog_joins_an_unencrypted_ca_only_when_told_to(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote.machine("a", "--no-encryption")
    root = tmp_path / "b"

    async def steps(dialog: Dialog) -> None:
        await dialog.test()
        assert "NOT encrypted" in str(dialog.screen.query_one("#found", Static).content)
        await dialog.enter()
        assert "not encrypted" in dialog.error
        assert not root.exists()
        await dialog.pilot.press("space")
        await dialog.enter()
        assert not dialog.is_open

    _in_dialog(remote, root, monkeypatch, steps)
    assert _files(root) == _files(tmp_path / "a")


def test_dialog_explains_what_is_wrong(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a"
    endpoint, bucket = remote.service["endpoint"], remote.service["bucket"]
    cases = [
        ({"s3_endpoint": "minio.local"}, "must be a URL"),
        ({"s3_endpoint": "http://[bad"}, "must be a URL"),
        ({"s3_endpoint": f"{endpoint}/{bucket}/"}, "out of the endpoint"),
        ({"s3_bucket": ""}, "Invalid bucket"),
        ({"s3_prefix": "../x"}, "Invalid prefix"),
        ({"s3_key_id": ""}, "access key ID is missing"),
        ({"s3_secret": "a b"}, "odd character"),
        ({"s3_endpoint": "http://127.0.0.1:1"}, "No answer from S3"),
    ]

    async def steps(dialog: Dialog) -> None:
        for changes, message in cases:
            await dialog.test(**changes)
            assert dialog.screen._step == "s3"
            assert message in dialog.error
        # Then it still works, once everything is right.
        await dialog.test()
        assert dialog.screen._step == "new"
        await dialog.pilot.press("escape")
        assert not dialog.is_open

    _in_dialog(remote, root, monkeypatch, steps)
    assert not root.exists()


def test_probe_names_a_missing_bucket(remote: Remote, tmp_path: Path) -> None:
    settings = {
        **{"endpoint": remote.service["endpoint"], "bucket": "ssltui-no-such-bucket"},
        **{"region": "auto", "prefix": remote.prefix, "encrypted": True},
    }
    credentials = {k: remote.service[k] for k in ("access_key_id", "secret_access_key")}
    with pytest.raises(StorageError, match="ssltui-no-such-bucket"):
        s3_setup.probe(tmp_path, settings, credentials)


@pytest.mark.skipif(
    "SSLTUI_TEST_S3_ENDPOINT" not in os.environ,
    reason="the in-memory server accepts any key",
)
def test_dialog_rejects_wrong_keys(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def steps(dialog: Dialog) -> None:
        for field in ("s3_key_id", "s3_secret"):
            await dialog.test(**{field: "0" * 32})
            assert dialog.screen._step == "s3"
            assert "access key" in dialog.error

    _in_dialog(remote, tmp_path / "a", monkeypatch, steps)


@pytest.mark.parametrize("reached", [False, True])
def test_dialog_failed_upload_leaves_no_ca_here(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reached: bool
) -> None:
    root = tmp_path / "a"

    async def steps(dialog: Dialog) -> None:
        await dialog.test()
        await dialog.fill(passphrase=PASSPHRASE, passphrase2=PASSPHRASE)
        with monkeypatch.context() as patch:
            # With *reached*, the CA gets there, but this machine never hears so.
            _break_puts(patch, "head.json", after=reached)
            if reached:
                patch.setattr(S3Client, "get", _fail)
            await dialog.enter()
        assert dialog.screen._step == "s3"
        assert "No CA was set up on this machine" in dialog.error
        assert _leftovers(root) == []

        await dialog.test()
        assert dialog.screen._step == ("join" if reached else "new")
        await dialog.enter()  # the passphrase is still filled in
        assert not dialog.is_open

    _in_dialog(remote, root, monkeypatch, steps)
    assert storage.is_remote(root)
    assert remote.head()["generation"] == 1


def test_dialog_leaves_an_existing_ca_alone(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a"
    ca.init_ca(root)
    config.ca_cert_path(root).unlink()
    before = config.ca_key_path(root).read_bytes()

    async def steps(dialog: Dialog) -> None:
        await dialog.test()
        assert "already holds files of a CA" in dialog.error

    _in_dialog(remote, root, monkeypatch, steps)
    assert config.ca_key_path(root).read_bytes() == before


def test_dialog_can_be_left_during_the_test_but_not_the_upload(
    remote: Remote, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "a"
    release = threading.Event()
    entered = threading.Event()

    def held(real: Callable) -> Callable:
        def call(*args):  # type: ignore[no-untyped-def]
            entered.set()
            assert release.wait(20)
            return real(*args)

        return call

    monkeypatch.setattr(s3_setup, "probe", held(s3_setup.probe))
    monkeypatch.setattr(s3_setup, "install", held(s3_setup.install))

    async def start(dialog: Dialog) -> None:
        release.clear()
        entered.clear()
        await dialog.pilot.press("enter")
        assert await asyncio.to_thread(entered.wait, 20)

    async def steps(dialog: Dialog) -> None:
        release.set()
        await dialog.test()
        await dialog.fill(passphrase=PASSPHRASE, passphrase2=PASSPHRASE)
        await start(dialog)
        await dialog.pilot.press("escape", "enter")
        assert dialog.is_open
        release.set()
        await dialog.pilot.app.workers.wait_for_complete()
        await dialog.pilot.pause()
        assert not dialog.is_open

    async def leave(dialog: Dialog) -> None:
        release.set()
        await dialog.test(s3_bucket="")  # fills in the rest
        await dialog.fill(s3_bucket=remote.service["bucket"])
        await start(dialog)
        await dialog.pilot.press("escape")
        assert not dialog.is_open
        release.set()

    _in_dialog(remote, tmp_path / "b", monkeypatch, leave)
    assert not (tmp_path / "b").exists()
    _in_dialog(remote, root, monkeypatch, steps)
    assert remote.head()["generation"] == 1
