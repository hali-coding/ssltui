"""Regression tests for the bugs found in the initial code review."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from ssltui import ca, config, renewal, store

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="requires openssl on PATH"
)
flask_required = pytest.mark.skipif(
    importlib.util.find_spec("flask") is None,
    reason="requires the optional 'api' extra (flask)",
)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "ca"
    ca.init_ca(r)
    return r


def _snapshot(root: Path, cn: str) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in config.cert_dir(root, cn).iterdir()}


def _extensions(root: Path, cn: str) -> str:
    return subprocess.run(
        ["openssl", "x509", "-noout", "-ext", "subjectAltName,basicConstraints"]
        + ["-in", str(config.cert_file(root, cn, "cert.crt"))],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def _set_stored(root: Path, cn: str, **changes: object) -> None:
    entry = store.get_cert(root, cn)
    assert entry is not None
    store.add_cert(root, {**entry, **changes})


def _cli(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "ssltui", "--dir", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


# --- Renewal ----------------------------------------------------------------


@pytest.mark.parametrize("stage", ["key", "sign", "install", "record"])
def test_failed_renewal_keeps_the_old_cert(
    root: Path, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    ca.issue_cert(root, "a.local")
    files, entry = _snapshot(root, "a.local"), store.get_cert(root, "a.local")

    with monkeypatch.context() as m:
        if stage in ("key", "sign"):
            real_openssl = ca.run_openssl
            command = {"key": "genpkey", "sign": "x509"}[stage]

            def failing(args: list[str], input: bytes | None = None) -> bytes:
                if args[0] == command:
                    raise ca.CAError("boom")
                return real_openssl(args, input)

            m.setattr(ca, "run_openssl", failing)
        elif stage == "install":
            real_replace = os.replace

            def replace(src: Path, dst: Path) -> None:
                # The key is already in place when the cert fails.
                if Path(src).name == "cert.crt" and Path(src).parent.name != "old":
                    raise OSError("disk full")
                real_replace(src, dst)

            m.setattr(ca.os, "replace", replace)
        else:

            def locked(*_: object) -> None:
                raise sqlite3.OperationalError("database is locked")

            m.setattr(store, "record_issued", locked)

        [(cn, ok, _)] = renewal.renew_all(root, threshold_days=999)
        assert (cn, ok) == ("a.local", False)

    assert _snapshot(root, "a.local") == files
    assert store.get_cert(root, "a.local") == entry
    assert not list(root.glob(".issue-*"))

    # Still due, so the next run succeeds.
    assert renewal.renew_all(root, threshold_days=999) == [("a.local", True, "renewed")]
    assert store.get_cert(root, "a.local")["serial"] != entry["serial"]


def test_failed_first_issue_leaves_nothing(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(store, "record_issued", fail)
    with pytest.raises(sqlite3.OperationalError):
        ca.issue_cert(root, "a.local")
    assert list((root / "certs").iterdir()) == []


def test_one_bad_cert_does_not_stop_the_others(root: Path) -> None:
    for cn in ("a.local", "b.local"):
        ca.issue_cert(root, cn)
    _set_stored(root, "a.local", sans=["DNS:not valid"])
    results = {cn: ok for cn, ok, _ in renewal.renew_all(root, threshold_days=999)}
    assert results == {"a.local": False, "b.local": True}


def test_renewal_keeps_sans_that_start_with_the_cn(root: Path) -> None:
    before = ca.issue_cert(root, "app", ["app.local", "app.example.com", "x.local"])
    after = ca.renew_cert(root, "app")
    assert after["sans"] == before["sans"]
    assert len(after["sans"]) == 4


def test_renewal_accepts_entries_stored_by_older_versions(root: Path) -> None:
    ca.issue_cert(root, "a.local")
    _set_stored(
        root,
        "a.local",
        sans=["DNS:a.local", "DNS:::1", "DNS:10.0.0.5", "DNS:b.local,DNS:c.local"],
        validity_days=0,
    )
    meta = ca.renew_cert(root, "a.local")
    assert meta["sans"] == [
        "DNS:a.local",
        "IP:::1",
        "IP:10.0.0.5",
        "DNS:b.local",
        "DNS:c.local",
    ]
    assert meta["validity_days"] == 1


def test_concurrent_renewals_leave_a_matching_pair(root: Path) -> None:
    ca.issue_cert(root, "a.local")
    threads = [
        threading.Thread(target=ca.renew_cert, args=(root, "a.local")) for _ in range(6)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(  # raises if the key does not match the cert
        config.cert_file(root, "a.local", "chain.crt"),
        config.cert_file(root, "a.local", "cert.key"),
    )
    on_disk = ca._read_serial(config.cert_file(root, "a.local", "cert.crt"))
    assert store.get_cert(root, "a.local")["serial"] == on_disk


def test_concurrent_revocations_all_reach_the_current_crl(root: Path) -> None:
    cns = [f"h{i}.local" for i in range(6)]
    serials = {ca.issue_cert(root, cn)["serial"] for cn in cns}
    threads = [threading.Thread(target=ca.revoke_cert, args=(root, cn)) for cn in cns]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    pem = renewal.last_crl_pem(config.crl_path(root))
    text = ca.run_openssl(["crl", "-noout", "-text"], input=pem).decode()
    listed = {
        line.split(":")[1].strip()
        for line in text.splitlines()
        if "Serial Number:" in line
    }
    assert listed == serials


def test_renew_on_uninitialised_dir_is_a_clean_error(tmp_path: Path) -> None:
    result = _cli(tmp_path, "renew")
    assert result.returncode == 1
    assert "CA not initialised" in result.stderr
    assert "Traceback" not in result.stderr
    assert list(tmp_path.iterdir()) == []


# --- Names and validity -----------------------------------------------------


@pytest.mark.parametrize(
    "san",
    ["evil.com,DNS:a.local", "IP:1.2.3.4,DNS:evil.com", "DNS:a.local, evil.com"],
)
def test_sans_cannot_escape_the_suffix_policy(tmp_path: Path, san: str) -> None:
    ca.init_ca(tmp_path, name_suffix=".local")
    with pytest.raises(ca.CAError, match="evil.com"):
        ca.issue_cert(tmp_path, "x.local", [san])


@pytest.mark.parametrize(
    "san",
    ["a.local\nbasicConstraints=CA:TRUE", "IP:nope", "URI:http://x", "IP:fe80::1%eth0"],
)
def test_malformed_sans_are_rejected(root: Path, san: str) -> None:
    with pytest.raises(ca.CAError):
        ca.issue_cert(root, "x.local", [san])


def test_ip_addresses_become_ip_sans(root: Path) -> None:
    ca.issue_cert(root, "10.0.0.5", ["::1", "192.168.1.1"])
    ext = _extensions(root, "10.0.0.5")
    assert "IP Address:10.0.0.5" in ext
    assert "IP Address:0:0:0:0:0:0:0:1" in ext
    assert "DNS:" not in ext


def test_validity_below_one_day_is_rejected(root: Path) -> None:
    with pytest.raises(ca.CAError, match="at least 1 day"):
        ca.issue_cert(root, "a.local", validity_days=0)


def test_wildcard_cannot_share_a_directory(root: Path) -> None:
    ca.issue_cert(root, "*.a.local")
    before = _snapshot(root, "*.a.local")
    with pytest.raises(ca.CAError, match="share its files"):
        ca.issue_cert(root, "wildcard.a.local")
    assert _snapshot(root, "*.a.local") == before


# --- CA initialisation ------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"server_fqdn": "bad name!"},
        {"server_fqdn": "a.com", "name_suffix": ".local"},
        {"subject": "no-slash"},
    ],
)
def test_failed_init_can_be_retried(tmp_path: Path, bad: dict[str, str]) -> None:
    with pytest.raises(ca.CAError):
        ca.init_ca(tmp_path, **bad)
    assert not config.ca_key_path(tmp_path).exists()
    ca.init_ca(tmp_path)


def test_init_never_overwrites_a_ca_key(root: Path) -> None:
    key = config.ca_key_path(root).read_bytes()
    config.ca_cert_path(root).unlink()
    with pytest.raises(ca.CAError, match="ca.crt is missing"):
        ca.init_ca(root)
    assert config.ca_key_path(root).read_bytes() == key


def test_reinit_does_not_inherit_old_settings(tmp_path: Path) -> None:
    ca.init_ca(tmp_path, name_suffix="local", server_fqdn="s.local")
    config.ca_key_path(tmp_path).unlink()
    config.ca_cert_path(tmp_path).unlink()
    ca.init_ca(tmp_path)
    assert store.get_name_suffix(tmp_path) is None
    assert store.get_server_fqdn(tmp_path) is None


# --- CLI and TUI ------------------------------------------------------------


def test_status_sorts_by_date(root: Path) -> None:
    for cn, expiry in [
        ("late.local", "Apr  1 00:00:00 2099 GMT"),
        ("early.local", "Sep  1 00:00:00 2098 GMT"),
    ]:
        ca.issue_cert(root, cn)
        _set_stored(root, cn, expiry=expiry)
    out = _cli(root, "status").stdout
    assert out.index("early.local") < out.index("late.local")


def test_get_works_after_moving_the_data_dir(root: Path, tmp_path: Path) -> None:
    ca.issue_cert(root, "a.local")
    moved = root.rename(tmp_path / "moved")
    out = tmp_path / "key.pem"
    out.touch(mode=0o644)
    result = _cli(moved, "get", "--cn", "a.local", "--what", "key", "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_tui_saves_keys_private(tmp_path: Path) -> None:
    from textual.app import App

    from ssltui.tui import SaveCertScreen

    async def save(path: Path, private: bool) -> int:
        app = App()
        async with app.run_test() as pilot:
            app.push_screen(SaveCertScreen("PEM", str(path), private=private))
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
        return stat.S_IMODE(path.stat().st_mode)

    old = os.umask(0o022)
    try:
        assert asyncio.run(save(tmp_path / "k.pem", True)) == 0o600
        assert asyncio.run(save(tmp_path / "c.pem", False)) == 0o644
    finally:
        os.umask(old)


def test_tui_shows_errors_that_contain_markup(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.app import App
    from textual.widgets import Input, Static

    from ssltui import tui

    monkeypatch.setattr(tui, "_root", lambda: root)

    async def run() -> str:
        app = App()
        async with app.run_test(size=(120, 50)) as pilot:
            screen = tui.IssueCertScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen.query_one("#cn", Input).value = "foo[/x]"
            screen._do_issue()
            await pilot.pause()
            return str(screen.query_one("#error", Static).render())

    assert "foo[/x]" in asyncio.run(run())


def test_enter_on_cancel_does_not_create_a_ca(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.app import App

    from ssltui import tui

    monkeypatch.setattr(tui, "_root", lambda: tmp_path)

    async def run() -> None:
        app = App()
        async with app.run_test(size=(120, 50)) as pilot:
            screen = tui.InitCAScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen.query_one("#cancel").focus()
            await pilot.press("enter")
            await pilot.pause()

    asyncio.run(run())
    assert list(tmp_path.iterdir()) == []


# --- API --------------------------------------------------------------------


@flask_required
@pytest.mark.parametrize(
    "body",
    [
        [1],
        {"cn": 5},
        {"cn": "q.local", "validity_days": None},
        {"cn": "q.local", "validity_days": 0},
        {"cn": "q.local", "sans": "ab.local"},
        {"cn": "q.local", "sans": [5]},
        {"cn": "q.local", "key_type": ["ec"]},
    ],
)
def test_api_rejects_malformed_bodies(root: Path, body: object) -> None:
    from ssltui.api import create_app

    client = create_app(root, "tok").test_client()
    response = client.post(
        "/api/v1/certs",
        data=json.dumps(body),
        headers={"Authorization": "Bearer tok"},
    )
    assert response.status_code == 400
    assert store.list_certs(root) == []


@flask_required
def test_non_ascii_token_is_unauthorised(root: Path) -> None:
    from ssltui.api import create_app

    client = create_app(root, "tok").test_client()
    headers = {"Authorization": "Bearer \u00e9"}
    assert client.get("/api/v1/certs", headers=headers).status_code == 401
    login = client.post("/dashboard/login", data={"token": "\u00e9"})
    assert login.status_code == 401


@flask_required
def test_running_server_picks_up_a_renewed_cert(tmp_path: Path) -> None:
    from ssltui.api import APIServer, server_ssl_context

    def free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    ca.init_ca(tmp_path, server_fqdn="s.local")
    ctx, _ = server_ssl_context(tmp_path)
    port = free_port()
    server = APIServer(
        "127.0.0.1", free_port(), "tok", tmp_path, https_port=port, ssl_context=ctx
    )
    server.start()
    try:
        first = ssl.get_server_certificate(("127.0.0.1", port))
        assert server.reload_server_cert() is False
        ca.renew_cert(tmp_path, "s.local")
        server.reload_server_cert()  # the watcher may have got there first
        assert ssl.get_server_certificate(("127.0.0.1", port)) != first
    finally:
        server.stop()


@flask_required
def test_concurrent_api_issues_create_one_cert(root: Path) -> None:
    from ssltui.api import create_app

    app = create_app(root, "tok")
    codes: list[int] = []

    def post() -> None:
        response = app.test_client().post(
            "/api/v1/certs",
            json={"cn": "a.local"},
            headers={"Authorization": "Bearer tok"},
        )
        codes.append(response.status_code)

    threads = [threading.Thread(target=post) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [201, 409, 409, 409]
