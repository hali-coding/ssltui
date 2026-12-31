# ssltui

A terminal UI for managing a local SSL Certificate Authority. Create a root CA,
issue leaf certificates with SANs, renew, and revoke — all from the keyboard.
Runs headlessly for cron-driven renewal too.

## Development-only tool

`ssltui` is for local development, CI, and private test environments only.
It is not a production PKI, is not appropriate for public-trust TLS, and should
not be used as a replacement for Let's Encrypt or a commercial CA.

Use it when you need locally trusted certificates for things like:

- local hostnames such as `*.local` or internal test domains
- integration tests that need HTTPS end-to-end
- ephemeral Kubernetes or container-based test environments
- homelab environments where you control the trust store

Do not expose the CA private key, issued private keys, or the API server to
untrusted networks. If you need publicly trusted certificates, use a real CA.

## Install

One line, as your normal user (no root):

```bash
curl -fsSL https://deploy.halicode.com/ssltui.sh | sh
```

You need a Linux host (WSL2 on Windows works) with `openssl` and either `curl`
or `wget` (`wget -qO- https://deploy.halicode.com/ssltui.sh | sh`). The installer takes care of the rest: it installs
[uv](https://docs.astral.sh/uv/) if it is missing (uv fetches Python 3.12+ when
the system has none), then the latest release of `ssltui`, including the
API/dashboard extra.

`ssltui` gets its own virtualenv under `~/.local/share/uv/tools/ssltui/`, with a
symlink at `~/.local/bin/ssltui`. If that directory is not on your `PATH`, the
installer tells you how to add it.

### Upgrade and uninstall

Re-run the installer to upgrade to the latest release. To remove `ssltui`:

```bash
uv tool uninstall ssltui
```

Uninstalling leaves your CA in `~/.local/share/ssltui/` untouched.

### Installer options

Set these on the `sh` side of the pipe:

| Variable | Effect |
|----------|--------|
| `SSLTUI_VERSION=v0.2.0` | Install a specific release |
| `SSLTUI_VERSION=main` | Track the `main` branch |
| `SSLTUI_EXTRAS=""` | TUI and CLI only, without Flask (no API or dashboard) |

```bash
curl -fsSL https://deploy.halicode.com/ssltui.sh | SSLTUI_VERSION=v0.2.0 sh
```

To read the script before running it:

```bash
curl -fsSL https://deploy.halicode.com/ssltui.sh -o ssltui-install.sh
less ssltui-install.sh
sh ssltui-install.sh
```

Each [GitHub release](https://github.com/hali-coding/ssltui/releases) also
carries the wheel, sdist, a version-pinned `install.sh` and `SHA256SUMS`. To run
from a git checkout instead, see [Development](#development).

## Quick start

```bash
ssltui
```

On first launch the CA is uninitialised. Press **i** or click **Init CA** to
create a root CA, then **n** to issue your first certificate.

When initialising the CA you can optionally **restrict the CN / SAN suffix**
(e.g. `.local`). Once set, every certificate the CA issues — via the TUI, CLI,
API, or cron renewal — must use names under that suffix; the CN and all DNS SANs
are validated at issue time (IP SANs are exempt). Leave the field blank to allow
any name. See [TUI.md](docs/TUI.md) for details.

The root CA is valid for 3 years and cannot be renewed. After that, create a new CA
and trust it on your machines again.

## Data directory

Certificates and keys are stored in `~/.local/share/ssltui/` by default.

Override with an environment variable:

```bash
SSLTUI_DIR=~/my-ca ssltui
```

Or pass the path as the first argument, shorthand for `--dir PATH` (also works
with subcommands):

```bash
ssltui ~/my-ca
ssltui ~/my-ca status
```

Each directory is an independent CA. You can maintain multiple CAs by pointing
at different directories (`SSLTUI_DIR` or `--dir`/the positional path shorthand);
there is currently no way to switch directories at runtime from within the TUI.

### Directory layout

```
~/.local/share/ssltui/
├── ca.key          # CA private key (0600)
├── ca.crt          # CA certificate (self-signed)
├── ca.db           # SQLite store: cert index, revocations, event log, counters
├── ca.crl          # revocation list history (PEM, last block is current)
├── api_token       # generated API/dashboard bearer token (0600)
├── certs/
│   └── <cn>/
│       ├── cert.crt    # signed leaf certificate
│       ├── cert.key    # leaf private key (0600)
│       └── chain.crt   # leaf + CA bundled
├── .lock           # held while certs or the CRL change (empty)
└── renewal.log     # written by the cron job, if you add it
```

[S3 mode](#keeping-the-ca-in-s3) adds `storage.json`, `s3_credentials.json` (0600)
and `s3_state.json`.

Cert and key material stays as flat PEM files under `certs/<cn>/`; all
metadata — the cert index, revocation list, an append-only event log, and the
serial / CRL-number counters — lives in the single SQLite database `ca.db`.
The TUI, the cron `renew` job and the API can run at the same time: changes to
certs and the CRL take turns through a lock file, and the database runs in WAL
mode so reading never waits.

### Keeping the CA in S3

The CA is local by default. Optionally, an S3-compatible bucket (Cloudflare R2,
MinIO, RustFS, AWS S3) can be the main store, so several machines can share one CA.
Choose S3 when you create the CA in the TUI, or move an existing CA there:

```bash
ssltui s3 setup --endpoint https://<account>.r2.cloudflarestorage.com --bucket my-bucket
```

What goes to the bucket is encrypted with a passphrase unless you turn that off.
See [S3.md](docs/S3.md).

## Using the TUI

The interactive TUI is the default mode (`ssltui`). Press **i** to
initialise the CA and **n** to issue a certificate. For the full keyboard
reference and the issue-form walkthrough, see [TUI.md](docs/TUI.md).

![ssltui TUI showing the certificate list](docs/artifacts/tui.png)

The certificate list shows each cert's CN, SANs, key type, expiry, and days
left, with footer key bindings for the common actions.

## Trusting the root CA

After creating your CA, get the root certificate in any of these ways:

- **From the command line** — `ssltui getroot --out local-ca.crt`.
- **In the TUI** — press **c** to view the root certificate PEM, then **y** to
  copy it to the clipboard or **s** to save it to a file.
- **From the dashboard** — if the API server is running, click **↓ Root CA cert** in
  the status bar to download `ca.crt`, or fetch `/dashboard/ca/ca.crt` directly;
  it needs no token. The dashboard never serves private keys.

The examples below assume the file is called `local-ca.crt`.

### Linux (system trust)

```bash
sudo cp local-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

### Chrome / Chromium

Settings → Privacy → Manage certificates → Authorities → Import

### Firefox

Settings → Privacy → View Certificates → Authorities → Import

### Windows (for WSL users)

In PowerShell (as Administrator):

```powershell
Import-Certificate -FilePath "local-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
```

## Headless / cron mode

Everything except creating a CA and revoking certificates can be done from the
command line. Those two are only in the TUI.

### Print expiry status

```bash
ssltui status          # exits 0 if all certs ok, 1 if any expired
ssltui ~/my-ca status  # same for a specific CA dir
```

### Renew expiring certs

Renews all certs expiring within 30 days (change the window with `--threshold`):

```bash
ssltui renew
ssltui renew --threshold 14
```

Renew a specific cert by CN:

```bash
ssltui renew --cert myapp.local
```

`renew` exits with 1 if a certificate could not be renewed. The old one then stays
in place, and the next run tries again.

### Issue non-interactively

```bash
ssltui issue --cn api.local --san www.api.local --san 10.0.0.1 --days 90
```

Repeat `--san` for each name. IPv4 and IPv6 addresses are recognised as such.
`--key-type rsa` selects RSA 4096 instead of EC P-384, and
`--days` defaults to 180 (maximum 825).

If the name already has a certificate, `issue` replaces it without asking and does
not revoke the old one. The TUI and the API refuse instead.

### Get the root CA certificate

Print the root CA certificate (PEM) to stdout — handy for piping into a trust
store. A short summary is written to stderr when run interactively, so the
redirected output stays a clean PEM:

```bash
ssltui getroot > local-ca.crt
# or write it directly
ssltui getroot --out local-ca.crt
```

### Get a certificate, key, chain, or bundle

Print or save material for an existing certificate. With no flags and a TTY,
it prompts interactively; non-interactively, `--cn` is required and `--what`
defaults to `cert`:

```bash
ssltui get --cn api.local --what cert            # to stdout
ssltui get --cn api.local --what key --out api.key  # key + chmod 600
ssltui get --cn api.local --what full --out api.pem # chain + key bundle
```

`--what` accepts `cert` (leaf cert), `key` (private key), `chain` (leaf + CA),
or `full` (chain + key concatenated).

### Print the audit log

```bash
ssltui audit   # every recorded event, oldest first
```

The log covers certificate issue, renewal and revocation, S3 restores, every private key
access (API, TUI and `ssltui get`), and rejected API requests.

### Cron entry

Nothing schedules renewal for you. Run `crontab -e` and add the line the
installer prints:

```
0 3 * * * $HOME/.local/bin/ssltui renew >> $HOME/.local/share/ssltui/renewal.log 2>&1
```

The same run also refreshes the CRL, which is valid for 30 days, when it is close
to expiry. If the CA is kept
in S3 with encryption, cron also needs a
[passphrase file](docs/S3.md#unattended-use).

## API mode

API mode starts a small Flask server for programmatic certificate issuance,
renewal, and downloads. It is intended for local automation and test tooling,
not internet-facing deployment.

### Prerequisites

- the CA must already be initialised
- Flask must be present: the installer includes it unless you set
  `SSLTUI_EXTRAS=""`
- provide an API token with `SSLTUI_API_TOKEN`, or use the generated
  `api_token` file in the CA directory

### Start the API server / dashboard

Bind to localhost by default:

```bash
ssltui serve
```

Listen on another address or port:

```bash
ssltui serve --host 0.0.0.0 --port 8080 --https-port 8443
```

#### Running in the background on a server

`ssltui serve` (like the TUI) runs in the foreground and stops when you log out.
To keep it running on a remote server after you disconnect, start it inside a
[tmux](https://github.com/tmux/tmux/wiki) session:

```bash
tmux new -s ssltui          # start a session
ssltui serve --host 0.0.0.0 --port 8080
# detach with Ctrl-b then d — the server keeps running
```

Reattach later with `tmux attach -t ssltui`. (`screen` or a systemd user
service work equally well.)

While the server runs, the TUI shows a live access log alongside historical
issue events:

![ssltui API server screen with live access log](docs/artifacts/api.png)

#### HTTP and HTTPS

If you supplied a **dashboard / API server FQDN** when initialising the CA,
`ssltui` issues a default certificate for that host and `serve` listens on
**both HTTP (`--port`, default 8080) and HTTPS (`--https-port`, default 8443)**,
advertising HTTPS as the default endpoint. If that server certificate is later
deleted or revoked, `serve` automatically falls back to HTTP only.

Clients connecting over HTTPS should trust your `ca.crt` (see
[Trusting the root CA](#trusting-the-root-ca)).

### Authentication

Every `/api/v1` request must include a bearer token:

```bash
Authorization: Bearer <token>
```

If you expose the server beyond localhost, treat that token like a secret. The
API can return private keys, so it should only be reachable from trusted test
infrastructure.

### Input validation

The `<cn>` path parameter is validated against a strict hostname allow-list
(DNS hostnames and wildcards only). Anything else — path separators, `..`, or
control characters — is rejected with `400 Bad Request` before any lookup.
Certificate, key, and chain downloads are confined to the CA's `certs/<cn>/`
directory, so a request can never read files outside it.

### Endpoints

- `GET /api/v1/certs` lists all certificates
- `POST /api/v1/certs` issues a new certificate
- `GET /api/v1/certs/<cn>` returns metadata for one certificate
- `POST /api/v1/certs/<cn>/renew` renews a certificate
- `GET /api/v1/certs/<cn>/cert.pem` downloads the leaf certificate
- `GET /api/v1/certs/<cn>/key.pem` downloads the private key
- `GET /api/v1/certs/<cn>/chain.pem` downloads the chain bundle
- `GET /api/v1/crl.pem` downloads the certificate revocation list

Example issue request:

```bash
curl -X POST http://127.0.0.1:8080/api/v1/certs \
  -H "Authorization: Bearer $SSLTUI_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "cn": "api.test.local",
    "sans": ["api.test.local", "web.test.local", "10.0.0.15"],
    "key_type": "ec",
    "validity_days": 30
  }'
```

Example download request:

```bash
curl -H "Authorization: Bearer $SSLTUI_API_TOKEN" \
  -o tls.crt \
  http://127.0.0.1:8080/api/v1/certs/api.test.local/cert.pem
```

### Kubernetes test integration

API mode is useful when a Kubernetes-based test harness needs short-lived TLS
material for internal services. A common pattern is:

1. start `ssltui serve` on a trusted runner, sidecar, or cluster-internal
   utility pod
2. create a cert for the test hostname before the suite starts
3. download the cert, key, and CA cert (`/dashboard/ca/ca.crt`) into a Kubernetes `Secret` or mounted
   test workspace
4. mount that material into the application pod and the test client pod
5. trust the CA cert in the test container so HTTPS verification succeeds

This works well for ephemeral environments such as `kind`, `k3d`, Minikube, or
CI-created namespaces where you control both the server and client trust stores.

Operational guidance:

- keep the API service cluster-internal; do not publish it through an ingress
- store the bearer token as a Kubernetes `Secret`
- scope each test run to its own CA directory when isolation matters
- prefer short certificate validity for ephemeral environments
- clean up issued certs and secrets with the rest of the test namespace

If your framework already provisions Secrets, the API call can be a pre-test
step that writes `tls.crt`, `tls.key`, and the CA cert into a Secret manifest
before the workload is deployed.

## Dashboard

Starting the API server also serves a read-only web dashboard at
`/dashboard` on the same host and port:

```bash
ssltui serve            # dashboard at http://127.0.0.1:8080/dashboard
```

![ssltui web dashboard with certificate list and live event log](docs/artifacts/webui.png)

Sign in with your API token. The dashboard:

- lists every issued certificate with its SANs, key type, and expiry, and
  refreshes automatically every 30 seconds
- streams a live event log (issued / renewed / revoked, CRL regeneration)
- lets you view and download the **certificate** and **chain** PEMs
- provides **root CA certificate**, **CRL**, and **audit log** (CSV) download
  links in the status bar (the audit log requires a signed-in session)

For safety, the dashboard never modifies the CA and never serves private keys —
key downloads are available only through the API and the TUI.

### API Designer

The **API Designer** button (top-right of the dashboard) builds a ready-to-run
request to any endpoint without leaving the browser:

![ssltui API Designer modal building a request](docs/artifacts/apidesigner.png)

1. pick an endpoint — the method badge and path update automatically
2. fill in the path parameter (`cn`, with autocomplete from your existing
   certificates) and any request-body fields (`sans`, `key_type`,
   `validity_days`)
3. choose an output format — **curl** (default), **HTTPie**,
   **JavaScript (fetch)**, **Raw HTTP**, or **PowerShell**
4. toggle **Show token** to reveal the bearer token, then **Copy**

The generated command is masked by default and copies with the real token. The
designer only *builds* commands — it never sends mutating requests from the
browser, keeping the dashboard read-only. For the full endpoint reference, see
[API.md](docs/API.md).

## Cipher policy

Only post-2020 suites are used. Keys default to EC P-384; RSA 4096 is also
available. Certificates are signed with SHA-384. The leaf cert validity cap is
825 days (matches Apple and browser requirements).

Forbidden: RC4, 3DES, MD5, SHA-1 signatures, RSA key exchange, export ciphers,
NULL ciphers.

## Development

To work on `ssltui`, or run unreleased code, use a git checkout. You need
[uv](https://docs.astral.sh/uv/) and `openssl`:

```bash
git clone https://github.com/hali-coding/ssltui.git
cd ssltui
uv sync --all-extras   # Python 3.12+, textual, Flask, Ruff and pytest in .venv
uv run ssltui          # run the checkout
```

In a checkout, prefix the commands in this document with `uv run`.

Two helper scripts install `uv` if needed, sync dependencies and start the app:
`./ssltui.sh` (TUI and CLI) and `./ssltui_web.sh` (API server and dashboard).
The `ssltui.sh` in the repository is this launcher, not the installer published
at `deploy.halicode.com/ssltui.sh`.

Lint, autofix, and format with [Ruff](https://docs.astral.sh/ruff/):

```bash
uv run ruff check .          # lint
uv run ruff check --fix .    # lint and apply safe autofixes
uv run ruff format .         # format in place
uv run ruff format --check . # verify formatting (what CI runs)
```

Run the tests (the TUI tests are skipped if `tmux` is not installed):

```bash
uv run pytest
```

The S3 tests use a small in-memory server, and CI also runs them against MinIO and
RustFS. To run them against a real service, set `SSLTUI_TEST_S3_ENDPOINT`,
`SSLTUI_TEST_S3_BUCKET`, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. They
only touch `ssltui-test/` in that bucket.

CI runs the same `ruff check`, `ruff format --check`, and `pytest` on every pull
request against `main` (see [.github/workflows/pr.yaml](.github/workflows/pr.yaml)).
Releases are described in [RELEASING.md](docs/RELEASING.md).
