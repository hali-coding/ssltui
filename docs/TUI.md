# ssltui TUI guide

The interactive terminal UI is the default mode. Launch it with:

```bash
ssltui
```

On first launch the CA is uninitialised. Press **i** or click **Init CA** to
create a root CA, then **n** to issue your first certificate.

If the CA is [kept in S3](S3.md) with encryption, `ssltui` first asks for the
passphrase, unless a passphrase file is set up. Press Enter to skip it and only
view certificates.

## Initialising the CA

Press **i** to open the Init CA form. First choose where to keep the CA: on this
machine (the default) or in [S3-compatible storage](#in-s3-compatible-storage).
Then fill in the CA details:

- **CA Subject (DN)** — the root certificate's distinguished name.
- **Dashboard / API server FQDN** — optional; issues a default HTTPS cert for
  this host so `ssltui serve` advertises HTTPS.
- **Restrict CN / SAN suffix** — optional name-suffix policy. Enter a suffix
  such as `.local` to lock every certificate this CA issues to names under that
  suffix; the CN and all DNS SANs are validated against it at issue time
  (`app.local` and `*.app.local` pass, `app.dev` is rejected). IP SANs are
  exempt. **Leave it blank to bypass the restriction and allow any name.** The
  policy is fixed at init and applies to every mode (TUI, CLI, API, cron renew).
- **Key type** — EC P-384 (default) or RSA 4096.

If you also supply a server FQDN, it must satisfy the suffix too, otherwise init
fails with a clear error.

### In S3-compatible storage

Choose it with **↓** and **Enter**, and fill in the endpoint, bucket, folder, region
and access key. If `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are set, the key is
filled in already. **Test connection** then checks the settings by writing and
deleting a small object, and says which setting is wrong if that fails. Nothing is
created before the test passes. What comes next depends on the bucket:

- **No CA in that folder yet**: choose a passphrase, fill in the CA details and
  create the CA. It is encrypted before upload unless you turn that off.
- **A CA is already there**: give its passphrase to join it from this machine, or go
  back and pick another folder. It is never overwritten.

If the upload fails, no CA is left on this machine. To move a CA that already exists
here to S3, use `ssltui s3 setup`. See [S3.md](S3.md) for how S3 storage works.

## Issuing a certificate

Press **n** to open the issue form:

- **CN** — the primary hostname, e.g. `myapp.local` or `*.myapp.local`
- **SANs** — additional names, space or comma-separated: DNS names and IP addresses.
  The CN is always included automatically. IPv4 and IPv6
  addresses are recognised as such.
- **Validity** — days, default 180, maximum 825. The form asks for confirmation
  at 200 days or more, because browsers may reject longer-lived certificates.
- **Key type** — EC P-384 (default) or RSA 4096

Example SAN values:

```
www.myapp.local, api.myapp.local, 192.168.1.10
```

Wildcard certs (`*.myapp.local`) automatically include the base domain
(`myapp.local`) as a second SAN.

If the CA was initialised with a name-suffix restriction, the issue form shows
the active policy (e.g. *names must be under `.local`*) and rejects a CN or DNS
SAN that falls outside it.

## Keyboard reference

### Main screen

| Key | Action |
|-----|--------|
| `i` | Initialise CA (hidden once CA exists) |
| `n` | Issue a new certificate |
| `c` | View the trusted root CA certificate |
| `d` | View the selected certificate |
| `x` | Revoke and delete the selected certificate |
| `t` | View the API bearer token |
| `a` | Export the audit log (CSV) |
| `r` | Refresh the table; in S3 mode, also fetch changes from other machines |
| `q` | Quit |
| `↑ ↓` | Navigate certificate list |
| `Enter` | Open certificate detail |

There is currently no way to change the CA root directory from within the
TUI — restart with a different `SSLTUI_DIR`/`--dir` (or positional path) to
work against another CA.

### Certificate detail

| Key | Action |
|-----|--------|
| `r` | Force-renew (re-issues the cert immediately) |
| `x` | Revoke and delete (asks for confirmation) |
| `Esc` | Close |

### Certificate / CA cert viewer

| Key | Action |
|-----|--------|
| `y` | Copy PEM to clipboard (OSC 52 — works in Windows Terminal). While the private key is shown, copies only the key |
| `k` | Toggle the private key into/out of the view (leaf certs only; each reveal, copy, or save while showing the key is recorded as a `key_download` audit event) |
| `s` | Save PEM to a file (prompts for path) — includes the key if it's currently shown |
| `q` / `Esc` | Back |

### Forms (issue cert, init CA)

| Key | Action |
|-----|--------|
| `Enter` | Issue form: advance to the next field, submit on Validity. Init CA form: create the CA, or test the S3 settings, straight away from any field. On a radio button that is highlighted but not chosen: choose it |
| `Esc` | Cancel |

## API server screen

Started via `ssltui serve` from an interactive terminal (see
[the README](../README.md#api-mode)). Without a terminal, `serve` runs headless
instead. The screen shows connection status and a live
request/event log.

| Key | Action |
|-----|--------|
| `t` | View the API bearer token |
| `i` | Show a curl example for issuing a certificate |
| `c` | Copy the dashboard URL to the clipboard |
| `q` | Stop the server and exit |
