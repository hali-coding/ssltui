# ssltui — Local SSL Certificate Authority TUI

## Project Overview

### Three modes are available, TUI is key

A terminal UI application for managing a local SSL certificate authority (CA), written in Python. It leans on the standard library plus `textual` for the TUI and an optional `flask` extra for the API/dashboard mode; all key and certificate operations shell out to the `openssl` CLI rather than a third-party cryptography library. Intended for local development environments and private networks on Linux hosts.

A headless CLI mode is provided for cron-based renewal of certificates and integration with other tools. 

A simple Flask API and dashboard mode is also available for issuing and downloading certificates programmatically.

## Tech Stack

| Concern | Module |
|---|---|
| TUI | `textual` |
| Cryptography / cert generation | `ssl`, `subprocess` → `openssl` CLI |
| Scheduling / renewal | `cron` entry + headless CLI mode |
| Config persistence | `sqlite` (stdlib) |
| Subprocess management | `subprocess` (stdlib) |
| Linting | `ruff` |


- Python's `ssl` module exposes verification and context objects but delegates key/cert generation to OpenSSL. The application shells out to `openssl` for all key and certificate operations — this is the standard pattern when avoiding a third-party cryptography library.

- Use strict type annotations.

- Ensure `ruff` passes with no errors or warnings.

- The token generated means everything, it can be used to download certs and keys, so it should be stored securely. 

## Cipher Policy

Use only post-2020 cipher suites. Minimum TLS 1.2, prefer TLS 1.3.

**Allowed cipher suites (TLS 1.3):**
- `TLS_AES_256_GCM_SHA384`
- `TLS_CHACHA20_POLY1305_SHA256`
- `TLS_AES_128_GCM_SHA256`

**Allowed cipher suites (TLS 1.2 fallback):**
- `ECDHE-ECDSA-AES256-GCM-SHA384`
- `ECDHE-RSA-AES256-GCM-SHA384`
- `ECDHE-ECDSA-CHACHA20-POLY1305`
- `ECDHE-RSA-CHACHA20-POLY1305`

**Forbidden:** RC4, 3DES, MD5, SHA-1 signatures, RSA key exchange (non-ECDHE), export ciphers, NULL ciphers.

**Key parameters:**
- RSA keys: 4096-bit minimum
- EC keys: P-384 (secp384r1) preferred, P-256 acceptable
- Signature hash: SHA-256 minimum, SHA-384 preferred
- CA cert validity: 10 years max
- Leaf cert validity: 825 days max (matches Apple/browser limits)

## Usage

- For public SSL recommend the user uses [Let's Encrypt](https://letsencrypt.org/) or a commercial CA. This tool is intended for local development and private networks only.

- The CA root key is generated unencrypted (no passphrase support). The CA is not intended for production use, and the user should be aware of the security implications of using a local CA.

- At init, allow the user to optionally restrict the CN/SAN name suffix (e.g. `.local`). The input is presented but can be bypassed (blank = unrestricted). The policy is stored in the `meta` table (`name_suffix`, normalised by `config.normalize_name_suffix`) and enforced in `ca.issue_cert` — the single chokepoint all modes funnel through — against the CN and every DNS SAN (IP SANs exempt). It is fixed at init time.

## Application Modes

### Interactive TUI mode (default)

```bash
ssltui
```

Full-screen textual UI. Entry point: `ssltui/tui.py`.

### Headless CLI mode

```bash
ssltui renew                        # renew all certs expiring within threshold
ssltui renew --cert common_name     # renew a specific cert
ssltui issue --cn foo.local [--san ...]  # non-interactive issue
ssltui status                       # print expiry table, exit 0 if all ok
ssltui get --cn foo.local --what cert  # print/save a cert, key, chain, or full bundle
ssltui getroot                      # print the root CA certificate (PEM) to stdout
ssltui audit                        # print the full stored event log
```

Subcommands, not `--flag` forms — `--dir PATH` (data dir override) is the only
top-level flag; it's parsed before the subcommand. Used by cron. Must produce
machine-readable output (exit codes + stdout) and never draw curses.

### API mode

- Use flask to create an API, only issue new cert, renew cert and download cert + key should be available. It requires an already initialized CA. The API should be protected with a token or password.
- Using a file system structure for cert storage can cause concurrency issues if multiple processes are trying to read/write the same files.

## Dashboard mode

- In flask serve mode display a simple dashboard with a list of existing cert, no modifications allowed via the GUI. Allow the user to download certs, no keys via web UI, only API and TUI. It should reload and show new certs / deleted certs / revoked certs every 30 seconds.

## CA Data Directory

Default: `~/.local/share/ssltui/` (overridden via `SSLTUI_DIR` env var or `--dir` flag).

```text
$SSLTUI_DIR/
├── ca.key          # CA private key (chmod 600)
├── ca.crt          # CA certificate (self-signed)
├── ca.db           # SQLite store: cert index, revocations, event log, counters
├── certs/
│   ├── <cn>/
│   │   ├── cert.crt
│   │   ├── cert.key   (chmod 600)
│   │   └── chain.crt  # cert + CA bundled
│   └── ...
├── api_token       # generated API/dashboard bearer token (chmod 600)
├── .lock           # lock file for cert and CRL changes (empty)
├── renewal.log     # output of the cron renewal job, if configured
└── ca.crl          # CRL history (PEM; created at init, a new block is appended on
                    # each revocation and by `renew` near expiry; last block is current)
```

### Metadata store (`ca.db`)

All cert metadata, revocations, counters (serial / CRL number), and an
append-only **event log** live in a single SQLite database (`ssltui/store.py`),
replacing the earlier `index.json`. WAL mode plus a busy timeout let the TUI,
the cron `renew` process, and the multi-threaded Flask API read and write
concurrently without explicit file locking. Cert/key material itself stays as
flat PEM files under `certs/<cn>/`.

SQLite does not cover those files or `ca.crl`, so issue, renew, revoke and CRL
generation hold an `flock` on `.lock` in the data dir (`ca._ca_lock`). New certs
are built in a staging directory in the data dir and moved into place only when
complete; if recording them fails, the previous files are put back. A failed
renewal therefore leaves the old cert usable and still due. Paths are derived
with `config.cert_file`, not read from the stored metadata, so the data dir can
be moved.

Tables: `certs` (CN → metadata JSON), `revoked` (serial → JSON), `events`
(`id`, `ts`, `type`, `cn`, `method`, `detail`), and `meta` (serial, crl_number,
server_fqdn, an optional `name_suffix` CN/SAN policy, and a `version` counter
the dashboard/TUI watchers poll to refresh).

Events record lifecycle actions (`issue`, `renew`, `revoke`) and every private
**key access** (`key_download`), plus rejected API requests (`invalid_request`),
each tagged with the originating `method`
(`api` / `tui` / `cli` / `cron`). The events table is the system of record for
the dashboard and TUI live activity logs.

## Renewal

Cron entry (printed by `install.sh`, added by the user with `crontab -e`):

```bash
0 3 * * * $HOME/.local/bin/ssltui renew >> $HOME/.local/share/ssltui/renewal.log 2>&1
```

Renewal threshold: renew if cert expires within 30 days (configurable). The `renew` command must be fully non-interactive and safe to run as a cron job with no TTY.


## Releases and installation

- Releases are cut by [release-please](https://github.com/googleapis/release-please)
  (`.github/workflows/release-please.yaml`, `release-please-config.json`,
  `.release-please-manifest.json`). Commits to `main` must follow Conventional
  Commits (`feat:`, `fix:`, `docs:`, `build(deps):` …); release-please keeps an
  open release PR that bumps the version and `CHANGELOG.md`. Merging it tags
  `vX.Y.Z`, creates the GitHub release, uploads wheel, sdist, a
  version-stamped `install.sh` and `SHA256SUMS`, and publishes the stamped
  installer to `https://deploy.halicode.com/ssltui.sh` (shared R2 bucket).
- The version lives in `pyproject.toml` and `ssltui/__init__.py`
  (`# x-release-please-version`); the workflow re-runs `uv lock` on the release
  PR branch so `uv.lock` follows. Never bump versions by hand.
- `install.sh` is the one-line installer (`curl … | sh`). It must stay POSIX
  `sh` (Ubuntu's `sh` is dash), wrap everything in `main()` so a truncated
  download cannot run, need no root, and install via
  `uv tool install` from the tag's GitHub source tarball (venv under
  `~/.local/share/uv/tools/ssltui`, symlink in `~/.local/bin`). Only the
  `STAMPED_VERSION=` assignment is stamped at release; the `"@VERSION@"`
  sentinel in the comparison must stay literal. It does not install
  the cron entry; it prints the line using the uv tool bin path.
- See `docs/RELEASING.md`.

## Infrastructure Requirements

- Linux host with Python 3.11+ and OpenSSL installed.
- Use `uv` for environment isolation.
- Do not require sudo or root privileges — the CA is intended for local development use only

## Coding Conventions

- Python 3.11+ minimum (uses `tomllib`, `match` statements acceptable).
- Minimal dependencies: standard library, plus `textual` (TUI) and an optional `flask` extra (API/dashboard). No third-party cryptography library — all key/cert work goes through the `openssl` CLI.
- All `openssl` calls go through a single `ca.run_openssl(args, input=None)` helper that captures stderr and raises a typed `CAError` on non-zero exit.
- Textual layout uses a screen stack: each screen is a `Screen`/`ModalScreen` subclass that builds its widgets in `compose()`, declares `BINDINGS`, and responds via `on_*` event handlers and `action_*` methods. Navigation is `push_screen` / `pop_screen` (dismiss).
- Secrets (private keys) are never logged or printed to stdout in any mode.
- File permissions enforced immediately after write: keys → 0o600, certs → 0o644, directories → 0o700.

## TUI features

- Support subject alternative name (and encourage it for certs).
- Support wildcard certs
- Support both RSA and EC keys (configurable per cert).
- Support for custom validity periods (within limits) with a default of 180 days

## Documentation

- The root README.md should include the overview, installation instructions, and usage examples. The `deploy.halicode.com` one-liner is the primary install method; examples use plain `ssltui`, and `uv run ssltui` belongs only in the Development section.

- The CLAUDE.md file should include the technical overview, architecture, and design decisions.

- Further documentation in the `docs/` directory.
