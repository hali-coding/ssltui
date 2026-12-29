"""Paths, defaults, and validated configuration."""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_override_dir: Path | None = None


def set_data_dir(path: Path) -> None:
    """Override the active CA root directory at runtime (survives env changes)."""
    global _override_dir
    _override_dir = path.expanduser().resolve()


def data_dir() -> Path:
    if _override_dir is not None:
        return _override_dir
    base = os.environ.get("SSLTUI_DIR")
    if base:
        return Path(base)
    return Path.home() / ".local" / "share" / "ssltui"


def ca_key_path(root: Path) -> Path:
    return root / "ca.key"


def ca_cert_path(root: Path) -> Path:
    return root / "ca.crt"


def db_path(root: Path) -> Path:
    return root / "ca.db"


def cert_dir(root: Path, cn: str) -> Path:
    # Validate against the strict hostname allow-list first: this is the
    # primary sanitizer for any CN that reaches a filesystem path, so every
    # caller (issue/renew/revoke) is covered regardless of prior validation.
    cn = validate_cn(cn)
    base = (root / "certs").resolve()
    candidate = (base / _safe_cn(cn)).resolve()
    # Defense in depth: must be exactly one level under certs/ — blocks "..",
    # absolute paths, and any other traversal that survives _safe_cn.
    if candidate.parent != base:
        raise ValueError(f"Invalid certificate common name: {cn!r}")
    return candidate


def cert_file(root: Path, cn: str, name: str) -> Path:
    """Path of *name* (cert.crt, cert.key or chain.crt) for *cn* under *root*.

    Derived rather than read from the stored metadata, whose absolute paths go
    stale when the data directory is moved.
    """
    return cert_dir(root, cn) / name


def lock_path(root: Path) -> Path:
    return root / ".lock"


def crl_path(root: Path) -> Path:
    return root / "ca.crl"


def api_token_path(root: Path) -> Path:
    return root / "api_token"


def storage_settings_path(root: Path) -> Path:
    return root / "storage.json"


def s3_credentials_path(root: Path) -> Path:
    return root / "s3_credentials.json"


def s3_state_path(root: Path) -> Path:
    return root / "s3_state.json"


def renewal_log_path(root: Path) -> Path:
    return root / "renewal.log"


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

CA_SUBJECT = "/CN=ssltui Local CA/O=ssltui/C=UK"
CA_VALIDITY_DAYS = 1095  # 3 years
LEAF_VALIDITY_DAYS = 180  # default leaf cert lifetime
LEAF_VALIDITY_MAX = 825  # hard cap (Apple/browser limit)
RENEWAL_THRESHOLD_DAYS = 30  # renew if expiry within this window

# Key parameters
RSA_BITS = 4096
EC_CURVE = "secp384r1"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


# CN is a DNS hostname or wildcard label — strict allow-list. No path
# separators, no traversal, no control characters.
_CN_RE = re.compile(r"^(\*\.)?([A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+$")


def validate_cn(cn: str) -> str:
    """Validate a certificate CN against a strict hostname allow-list.

    Returns the stripped CN. Raises ValueError on anything that isn't a plain
    DNS hostname or wildcard (rejecting path separators, ``..``, control chars).
    """
    cn = cn.strip()
    if not cn or len(cn) > 253 or not _CN_RE.match(cn):
        raise ValueError(f"Invalid certificate common name: {cn!r}")
    return cn


def _safe_cn(cn: str) -> str:
    """Map a CN to a safe filesystem name."""
    return cn.replace("*", "wildcard").replace("/", "_")


def same_cert_dir(cn: str, other: str) -> bool:
    """True if two different CNs would share a directory (``*.x``/``wildcard.x``)."""
    return cn != other and _safe_cn(cn) == _safe_cn(other)


def write_private(path: Path, data: bytes) -> None:
    """Write *data* to *path* with mode 0600, never exposing it more widely.

    The mode is applied before any content is written, also when the file
    already exists with looser permissions.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)


def write_json_private(path: Path, data: dict) -> None:
    """Replace *path* with *data* as JSON (mode 0600), in one step."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    try:
        write_private(tmp, json.dumps(data, indent=2).encode() + b"\n")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


# A name-suffix policy is a plain dotted DNS label sequence (no wildcard, no
# leading dot) — e.g. "local" or "dev.corp". The empty string means no policy.
_SUFFIX_RE = re.compile(r"^([A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+$")


def normalize_name_suffix(raw: str) -> str:
    """Normalise a CA name-suffix policy string.

    Strips surrounding whitespace and a single leading dot and lowercases, so
    ``.local`` and ``local`` are stored identically. Returns ``""`` when the
    value is blank (the user bypassed the restriction). Raises ``ValueError``
    when a non-empty value isn't a plain dotted DNS label sequence.
    """
    s = raw.strip()
    if s.startswith("."):
        s = s[1:].strip()
    s = s.lower()
    if not s:
        return ""
    if len(s) > 253 or not _SUFFIX_RE.match(s):
        raise ValueError(f"Invalid name suffix: {raw!r}")
    return s


def name_matches_suffix(name: str, suffix: str) -> bool:
    """True if a DNS name satisfies the configured ``suffix`` restriction.

    The name must equal the suffix or sit under it (``app.local`` for a
    ``local`` suffix). Comparison is case-insensitive; ``suffix`` is expected to
    already be normalised via :func:`normalize_name_suffix`.
    """
    name = name.strip().lower()
    suffix = suffix.lower()
    return name == suffix or name.endswith("." + suffix)
