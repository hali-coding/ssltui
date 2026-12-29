"""CA lifecycle: init, issue, revoke, renew.

All key/cert operations shell out to openssl. Private keys are never
logged or printed.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import shutil
import socket
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from ssltui import config, storage
from ssltui.openssl import CAError, run_openssl

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CertChangedError(CAError):
    """Raised when a cert is no longer the one the caller wanted to renew."""


class CertExistsError(CAError):
    """Raised when a cert already exists and replacing it was not asked for."""


# ---------------------------------------------------------------------------
# Locking
# ---------------------------------------------------------------------------


@contextmanager
def _ca_lock(root: Path) -> Iterator[None]:
    """Serialise operations that change cert files or the CRL.

    SQLite only protects the metadata. Without this, two renewals of one CN can
    leave a key that does not match its cert, a renewal can bring back a cert
    that is being revoked, and two revocations can publish a CRL that lacks one
    of them. Works across processes and threads; not re-entrant.

    The body also runs in a storage transaction: with S3 as the main store it
    starts from the latest state and is undone if the result cannot be uploaded.
    """
    with storage.locked(root), storage.backend(root).transaction():
        yield


def _generate_key(key_type: str, dest: Path) -> None:
    """Generate a private key of *key_type* at *dest* (mode 0600)."""
    if key_type == "ec":
        algorithm, option = "EC", f"ec_paramgen_curve:{config.EC_CURVE}"
    elif key_type == "rsa":
        algorithm, option = "RSA", f"rsa_keygen_bits:{config.RSA_BITS}"
    else:
        raise CAError(f"Unknown key type: {key_type!r}. Use 'ec' or 'rsa'.")
    run_openssl(
        ["genpkey", "-algorithm", algorithm, "-pkeyopt", option, "-out", str(dest)]
    )
    dest.chmod(0o600)


# ---------------------------------------------------------------------------
# CA initialisation
# ---------------------------------------------------------------------------


def init_ca(
    root: Path,
    key_type: str = "ec",
    subject: str | None = None,
    server_fqdn: str | None = None,
    name_suffix: str | None = None,
) -> None:
    """Create CA key and self-signed certificate in *root*.

    Args:
        root: Data directory (created if absent).
        key_type: ``"ec"`` (default, P-384) or ``"rsa"`` (4096-bit).
        subject: OpenSSL subject string; defaults to config.CA_SUBJECT.
        server_fqdn: Optional FQDN for the dashboard/API server. When given,
            a leaf certificate is issued for it and recorded as the server
            cert so ``ssltui serve`` can present HTTPS by default.
        name_suffix: Optional CN/SAN name-suffix policy (e.g. ``".local"``).
            When set, every later cert request must use names under this
            suffix. Blank/None leaves issuance unrestricted.
    """
    try:
        name_suffix = config.normalize_name_suffix(name_suffix or "")
    except ValueError as exc:
        raise CAError(str(exc)) from exc

    # Check everything the user typed before creating anything: once ca.key and
    # ca.crt exist, a second attempt is refused.
    server_fqdn = (server_fqdn or "").strip()
    if server_fqdn:
        try:
            server_fqdn = config.validate_cn(server_fqdn)
        except ValueError as exc:
            raise CAError(str(exc)) from exc
        _enforce_name_suffix(name_suffix, server_fqdn, _build_san_list(server_fqdn, []))

    if storage.is_remote(root):
        raise CAError(
            "This data directory keeps its CA in S3. Run 'ssltui s3 disable' "
            "before creating a new CA here."
        )

    key_path = config.ca_key_path(root)
    cert_path = config.ca_cert_path(root)

    if key_path.exists() and cert_path.exists():
        raise CAError(
            "CA already initialised. Delete ca.key and ca.crt to reinitialise."
        )
    if key_path.exists() or cert_path.exists():
        found, missing = (
            (key_path, cert_path) if key_path.exists() else (cert_path, key_path)
        )
        raise CAError(
            f"{found.name} exists but {missing.name} is missing. Restore "
            f"{missing.name}, or delete {found.name} to create a new CA."
        )

    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    (root / "certs").mkdir(mode=0o700, exist_ok=True)

    if subject is None:
        subject = config.CA_SUBJECT

    # Build the key and certificate aside, so a failure leaves no half-made CA.
    with tempfile.TemporaryDirectory(dir=root, prefix=".init-") as _tmp:
        new_key = Path(_tmp) / "ca.key"
        new_cert = Path(_tmp) / "ca.crt"
        _generate_key(key_type, new_key)
        run_openssl(
            [
                "req",
                "-new",
                "-x509",
                "-key",
                str(new_key),
                "-out",
                str(new_cert),
                "-days",
                str(config.CA_VALIDITY_DAYS),
                "-subj",
                subject,
                "-sha384",
                "-extensions",
                "v3_ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
            ]
        )
        new_cert.chmod(0o644)
        os.replace(new_key, key_path)
        os.replace(new_cert, cert_path)

    generate_crl(root)
    config.write_private(
        config.api_token_path(root), secrets.token_hex(32).encode("ascii")
    )

    # Persist the name-suffix policy before issuing anything so the default
    # server cert below is validated against it too. Both settings are written
    # even when blank: ca.db may still hold those of an earlier CA.
    from ssltui.store import set_name_suffix, set_server_fqdn

    set_name_suffix(root, name_suffix or None)
    set_server_fqdn(root, None)

    # --- Default dashboard/API server certificate ---
    if server_fqdn:
        # Include the host's local IPs as SANs so the dashboard/API can be
        # reached over a raw IP (e.g. https://192.168.1.10:8443) and not just
        # the FQDN.
        issue_cert(root, cn=server_fqdn, sans=local_ip_sans(), key_type=key_type)
        set_server_fqdn(root, server_fqdn)


# ---------------------------------------------------------------------------
# Certificate issuance
# ---------------------------------------------------------------------------


def issue_cert(
    root: Path,
    cn: str,
    sans: list[str] | None = None,
    key_type: str = "ec",
    validity_days: int = config.LEAF_VALIDITY_DAYS,
    method: str = "tui",
    replace: bool = True,
) -> dict:
    """Issue a signed leaf certificate.

    Returns the metadata dict that was written to the store. ``method`` records
    which interface triggered the issue (api/tui/cli/cron). With
    ``replace=False`` an existing cert for *cn* raises CertExistsError; the check
    is made under the CA lock, so two requests at once cannot both pass it.
    """
    from ssltui.store import get_cert

    _require_ca(root)
    if validity_days < 1:
        raise CAError("Validity must be at least 1 day.")
    with _ca_lock(root):
        if not replace and get_cert(root, cn.strip()) is not None:
            raise CertExistsError(
                f"a certificate for {cn.strip()!r} already exists; "
                "revoke it before issuing a new one"
            )
        return _issue(root, cn, sans, key_type, validity_days, method, "issue")


def _require_ca(root: Path) -> None:
    if not config.ca_key_path(root).exists():
        raise CAError("CA not initialised. Run init_ca() first.")


def _issue(
    root: Path,
    cn: str,
    sans: list[str] | None,
    key_type: str,
    validity_days: int,
    method: str,
    event_type: str,
) -> dict:
    """Sign a new key and cert for *cn* and install them. Needs the CA lock.

    Everything is built in a staging directory first. Files already in place for
    this CN are only replaced once the new ones are complete, and are put back if
    recording the new cert fails.
    """
    from ssltui.store import (
        get_cert,
        get_name_suffix,
        list_certs,
        next_serial,
        record_issued,
    )

    try:
        cn = config.validate_cn(cn)
    except ValueError as exc:
        raise CAError(str(exc)) from exc

    validity_days = min(validity_days, config.LEAF_VALIDITY_MAX)
    san_list = _build_san_list(cn, sans)
    _enforce_name_suffix(get_name_suffix(root), cn, san_list)

    if get_cert(root, cn) is None:
        for other in list_certs(root):
            if config.same_cert_dir(cn, other["cn"]):
                raise CAError(
                    f"{cn!r} would share its files with the existing "
                    f"certificate for {other['cn']!r}."
                )

    cert_dir = config.cert_dir(root, cn)
    try:
        with tempfile.TemporaryDirectory(dir=root, prefix=".issue-") as _tmp:
            staging = Path(_tmp)
            key_path = staging / "cert.key"
            csr_path = staging / "cert.csr"
            cert_path = staging / "cert.crt"
            chain_path = staging / "chain.crt"
            ext_path = staging / "cert.ext"

            _generate_key(key_type, key_path)
            run_openssl(
                [
                    "req",
                    "-new",
                    "-key",
                    str(key_path),
                    "-out",
                    str(csr_path),
                    "-subj",
                    f"/CN={cn}",
                    "-sha384",
                ]
            )

            ext_path.write_text(_build_ext_file(",".join(san_list)))
            run_openssl(
                [
                    "x509",
                    "-req",
                    "-in",
                    str(csr_path),
                    "-CA",
                    str(config.ca_cert_path(root)),
                    "-CAkey",
                    str(config.ca_key_path(root)),
                    "-set_serial",
                    str(next_serial(root)),
                    "-out",
                    str(cert_path),
                    "-days",
                    str(validity_days),
                    "-sha384",
                    "-extfile",
                    str(ext_path),
                    "-extensions",
                    "req_ext",
                ]
            )
            cert_path.chmod(0o644)

            # Chain is leaf + CA.
            chain_path.write_bytes(
                cert_path.read_bytes() + config.ca_cert_path(root).read_bytes()
            )
            chain_path.chmod(0o644)

            metadata = {
                "cn": cn,
                "sans": san_list,
                "key_type": key_type,
                "serial": _read_serial(cert_path),
                "issued": datetime.now(UTC).isoformat(),
                "expiry": _read_expiry(cert_path),
                "validity_days": validity_days,
                "cert": str(cert_dir / "cert.crt"),
                "key": str(cert_dir / "cert.key"),
                "chain": str(cert_dir / "chain.crt"),
            }

            with _installed(staging, cert_dir):
                record_issued(root, metadata, event_type, method)
    except OSError as exc:
        raise CAError(f"Could not write certificate files: {exc}") from exc

    return metadata


@contextmanager
def _installed(staging: Path, cert_dir: Path) -> Iterator[None]:
    """Move the staged files into *cert_dir*, undoing it if the body raises."""
    names = ("cert.key", "cert.crt", "chain.crt")
    created = not cert_dir.exists()
    cert_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup = staging / "old"
    backup.mkdir()
    for name in names:
        if (cert_dir / name).exists():
            shutil.copy2(cert_dir / name, backup / name)
    try:
        for name in names:
            os.replace(staging / name, cert_dir / name)
        yield
    except BaseException:
        for name in names:
            if (backup / name).exists():
                os.replace(backup / name, cert_dir / name)
            else:
                (cert_dir / name).unlink(missing_ok=True)
        if created:
            cert_dir.rmdir()
        raise


# ---------------------------------------------------------------------------
# Renewal
# ---------------------------------------------------------------------------


def renew_cert(
    root: Path, cn: str, method: str = "tui", serial: str | None = None
) -> dict:
    """Re-issue a cert for *cn*, preserving its key type and SANs.

    With *serial*, only if that is still the current cert: otherwise raises
    CertChangedError, because someone else renewed or revoked it meanwhile.

    If this fails, the existing cert, key and index entry stay as they were, so
    the next run tries again.
    """
    from ssltui.store import get_cert

    _require_ca(root)
    with _ca_lock(root):
        entry = get_cert(root, cn)
        if entry is None:
            if serial is not None:
                raise CertChangedError("no longer exists")
            raise CAError(f"No cert found for CN={cn!r}.")
        if serial is not None and entry["serial"] != serial:
            raise CertChangedError("already renewed")
        return _issue(
            root,
            cn=entry["cn"],
            sans=entry["sans"],
            key_type=entry.get("key_type", "ec"),
            validity_days=max(1, entry.get("validity_days", config.LEAF_VALIDITY_DAYS)),
            method=method,
            event_type="renew",
        )


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------


def revoke_cert(root: Path, cn: str, method: str = "tui") -> None:
    """Revoke a cert, update ca.crl, delete its files, and remove it from the store."""
    from ssltui.store import add_event, add_revoked, get_cert, remove_cert

    _require_ca(root)
    with _ca_lock(root):
        entry = get_cert(root, cn)
        if entry is None:
            raise CAError(f"No cert found for CN={cn!r}.")

        add_revoked(
            root,
            {
                "cn": cn,
                "serial": entry["serial"],
                "expiry": entry["expiry"],
                "revoked_at": datetime.now(UTC).isoformat(),
            },
        )
        _generate_crl(root)

        cd = config.cert_dir(root, cn)
        if cd.exists():
            shutil.rmtree(cd)

        remove_cert(root, cn)
        add_event(root, "revoke", cn=cn, method=method)


def generate_crl(root: Path) -> Path:
    """Generate a signed CRL via openssl and append the PEM block to ca.crl.

    Each call appends one PEM CRL block so the file accumulates a full history.
    Returns the path to ca.crl.
    """
    _require_ca(root)
    with _ca_lock(root):
        return _generate_crl(root)


def _generate_crl(root: Path) -> Path:
    """Body of :func:`generate_crl`. Needs the CA lock."""
    from ssltui.store import list_revoked, next_crl_number

    revoked = list_revoked(root)
    crl_num = next_crl_number(root)

    with tempfile.TemporaryDirectory() as _tmp:
        tmpdir = Path(_tmp)
        (tmpdir / "newcerts").mkdir()

        seen: set[str] = set()
        lines = []
        for r in revoked:
            serial = r["serial"]
            if len(serial) % 2:
                serial = "0" + serial
            if serial in seen:
                continue
            seen.add(serial)
            expiry = _to_openssl_date(r["expiry"])
            revoked_at = _to_openssl_date(r["revoked_at"])
            lines.append(
                f"R\t{expiry}\t{revoked_at}\t{serial}\tunknown\t/CN={r['cn']}\n"
            )
        (tmpdir / "index.txt").write_text("".join(lines))
        (tmpdir / "index.txt.attr").write_text("unique_subject = no\n")
        (tmpdir / "crlnumber").write_text(f"{crl_num:04X}\n")
        (tmpdir / "openssl.cnf").write_text(_build_crl_config(tmpdir, root))

        crl_tmp = tmpdir / "crl.pem"
        run_openssl(
            [
                "ca",
                "-gencrl",
                "-config",
                str(tmpdir / "openssl.cnf"),
                "-out",
                str(crl_tmp),
            ]
        )

        dest = config.crl_path(root)
        with open(dest, "ab") as f:
            f.write(crl_tmp.read_bytes())
        dest.chmod(0o644)

    return dest


# ---------------------------------------------------------------------------
# CA info helpers
# ---------------------------------------------------------------------------


def ca_fingerprint(root: Path) -> str:
    out = run_openssl(
        [
            "x509",
            "-noout",
            "-fingerprint",
            "-sha256",
            "-in",
            str(config.ca_cert_path(root)),
        ]
    )
    return out.decode().strip().split("=", 1)[-1]


def ca_expiry(root: Path) -> str:
    out = run_openssl(
        ["x509", "-noout", "-enddate", "-in", str(config.ca_cert_path(root))]
    )
    return out.decode().strip().split("=", 1)[-1]


def ca_subject(root: Path) -> str:
    out = run_openssl(
        ["x509", "-noout", "-subject", "-in", str(config.ca_cert_path(root))]
    )
    return out.decode().strip().split("=", 1)[-1]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def local_ip_sans() -> list[str]:
    """Return ``IP:`` SAN entries for the loopback and primary local addresses.

    Used when issuing the default dashboard/API server cert so it is valid when
    reached over a raw IP, not just the FQDN. Best-effort: detection failures are
    silently skipped.
    """
    ips: list[str] = ["127.0.0.1", "::1"]

    # Primary outbound IPv4 — connecting a UDP socket sends no packets but lets
    # the OS pick the source address for the default route.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ips.append(s.getsockname()[0])
        finally:
            s.close()
    except OSError:
        pass

    # Whatever the hostname resolves to (covers extra interfaces).
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.append(info[4][0])
    except OSError:
        pass

    seen: set[str] = set()
    out: list[str] = []
    for ip in ips:
        ip = ip.split("%", 1)[0]  # strip IPv6 zone id (e.g. fe80::1%eth0)
        if ip and ip not in seen:
            seen.add(ip)
            out.append(f"IP:{ip}")
    return out


def _enforce_name_suffix(suffix: str | None, cn: str, san_list: list[str]) -> None:
    """Reject the request if the CN or any DNS SAN escapes the CA's policy.

    IP SANs are exempt — a name-suffix policy only constrains DNS hostnames.
    No-op when the CA was initialised without a suffix restriction.
    """
    if not suffix:
        return

    names = [cn] + [e[4:] for e in san_list if e.startswith("DNS:")]
    offenders = [n for n in names if not config.name_matches_suffix(n, suffix)]
    if offenders:
        uniq = ", ".join(dict.fromkeys(offenders))
        raise CAError(
            f"name(s) not permitted by CA policy (must be under .{suffix}): {uniq}"
        )


def _build_san_list(cn: str, extra_sans: list[str] | None) -> list[str]:
    """Build the full SAN list, always including the CN.

    Every entry is validated, because the list is written into an openssl config
    file: an unchecked comma or newline there adds names the suffix policy never
    saw. Commas separate names, as they do in the TUI.
    """
    names = [cn]
    if cn.startswith("*."):
        names.append(cn[2:])  # also cover the base domain
    for san in extra_sans or []:
        names.extend(san.split(","))

    sans: list[str] = []
    for name in names:
        entry = _normalize_san(name)
        if entry and entry not in sans:
            sans.append(entry)
    return sans


def _normalize_san(raw: str) -> str | None:
    """Return *raw* as a ``DNS:`` or ``IP:`` entry, or None if it is blank.

    An IP address always becomes an ``IP:`` entry, even when written as
    ``DNS:10.0.0.5``: clients do not match addresses against DNS names.
    """
    value = raw.strip()
    prefix, sep, rest = value.partition(":")
    kind = prefix.upper() if sep else ""
    if kind in ("DNS", "IP"):
        value = rest.strip()
    value = value.removesuffix(".")
    if not value:
        return None

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None and "%" not in value:
        return f"IP:{address}"
    if kind == "IP":
        raise CAError(f"Invalid IP address in SAN: {raw!r}")
    try:
        return f"DNS:{config.validate_cn(value)}"
    except ValueError as exc:
        raise CAError(f"Invalid subject alternative name: {raw!r}") from exc


def _build_ext_file(san_ext: str) -> str:
    return (
        "[req_ext]\n"
        "subjectAltName = " + san_ext + "\n"
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth, clientAuth\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid,issuer\n"
    )


def _read_serial(cert_path: Path) -> str:
    out = run_openssl(["x509", "-noout", "-serial", "-in", str(cert_path)])
    return out.decode().strip().split("=", 1)[-1]


def _read_expiry(cert_path: Path) -> str:
    out = run_openssl(["x509", "-noout", "-enddate", "-in", str(cert_path)])
    return out.decode().strip().split("=", 1)[-1]


def _to_openssl_date(date_str: str) -> str:
    """Convert ISO 8601 or OpenSSL notAfter strings to YYYYMMDDHHMMSSZ."""
    date_str = date_str.strip()
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except ValueError:
        dt = datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    return dt.strftime("%y%m%d%H%M%SZ")


def _build_crl_config(tmpdir: Path, root: Path) -> str:
    return (
        "[ ca ]\n"
        "default_ca = CA_default\n\n"
        "[ CA_default ]\n"
        f"dir             = {tmpdir}\n"
        "database        = $dir/index.txt\n"
        "new_certs_dir   = $dir/newcerts\n"
        f"certificate     = {config.ca_cert_path(root)}\n"
        f"private_key     = {config.ca_key_path(root)}\n"
        "crlnumber       = $dir/crlnumber\n"
        "default_md      = sha384\n"
        "default_crl_days = 30\n"
        "policy          = policy_anything\n\n"
        "[ policy_anything ]\n"
        "countryName             = optional\n"
        "stateOrProvinceName     = optional\n"
        "localityName            = optional\n"
        "organizationName        = optional\n"
        "organizationalUnitName  = optional\n"
        "commonName              = supplied\n"
        "emailAddress            = optional\n"
    )
