#!/bin/sh
# ssltui installer — installs the `ssltui` command for the current user.
#
#   curl -fsSL https://deploy.halicode.com/ssltui.sh | sh
#   wget -qO-  https://deploy.halicode.com/ssltui.sh | sh
#
# The copy published with a release (deploy.halicode.com and the release's
# install.sh asset) is stamped with that release and installs it; the copy in
# the repository is unstamped and resolves the latest release.
#
# Environment overrides:
#   SSLTUI_VERSION   release tag to install (e.g. v0.2.0), "latest",
#                    or a branch name such as "main"
#   SSLTUI_EXTRAS    pip extras to install (default: "api" — Flask API/dashboard);
#                    set to "" for the TUI/CLI only
#
# No root required. ssltui goes into its own venv under ~/.local/share/uv/tools/
# with a symlink in ~/.local/bin (uv, if missing, also lands in ~/.local/bin).
# The whole script is wrapped in main() so a truncated download never runs.

set -eu

SSLTUI_REPO="hali-coding/ssltui"
# Rewritten to the release version by the release workflow. Only this
# assignment is stamped: the comparison in main() keeps the bare sentinel.
STAMPED_VERSION="@VERSION@"

say() { printf 'ssltui-install: %s\n' "$*"; }
err() { printf 'ssltui-install: error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# fetch URL — print the body to stdout using curl or wget.
fetch() {
    if have curl; then
        curl -fsSL "$1"
    elif have wget; then
        wget -qO- "$1"
    else
        err "neither curl nor wget found; install one and retry"
    fi
}

# latest_tag — resolve the newest release tag from the /releases/latest redirect
# (avoids the API rate limit and any JSON parsing). Prints nothing if none.
latest_tag() {
    url="https://github.com/${SSLTUI_REPO}/releases/latest"
    if have curl; then
        final=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$url" 2>/dev/null || true)
    else
        final=$(wget -S --spider --max-redirect=5 "$url" 2>&1 \
            | sed -n 's/^ *[Ll]ocation: *\([^ ]*\).*/\1/p' | tail -n 1 | tr -d '\r' || true)
    fi
    case "$final" in
        */releases/tag/*) printf '%s\n' "${final##*/}" ;;
        *) ;;
    esac
}

ensure_uv() {
    if have uv; then
        return 0
    fi
    say "uv not found — installing it via the official installer"
    fetch https://astral.sh/uv/install.sh | sh
    PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    export PATH
    have uv || err "uv was installed but is not on PATH; open a new shell and retry"
}

main() {
    case "$(uname -s)" in
        Linux) ;;
        *) say "warning: ssltui targets Linux; continuing on $(uname -s) anyway" ;;
    esac

    have openssl || err "openssl not found in PATH; install OpenSSL first (e.g. apt install openssl)"

    PATH="$HOME/.local/bin:$PATH"
    export PATH
    ensure_uv

    if [ -n "${SSLTUI_VERSION:-}" ]; then
        version="$SSLTUI_VERSION"
    elif [ "$STAMPED_VERSION" != "@VERSION@" ]; then
        version="v$STAMPED_VERSION"
    else
        version="latest"
    fi
    if [ "$version" = "latest" ]; then
        version=$(latest_tag)
        if [ -z "$version" ]; then
            say "no published release found — installing from the main branch"
            version="main"
        fi
    fi

    case "$version" in
        v[0-9]* | [0-9]*) ref="refs/tags/$version" ;;
        *) ref="refs/heads/$version" ;;
    esac
    source_url="https://github.com/${SSLTUI_REPO}/archive/${ref}.tar.gz"

    extras="${SSLTUI_EXTRAS-api}"
    if [ -n "$extras" ]; then
        spec="ssltui[$extras] @ $source_url"
    else
        spec="ssltui @ $source_url"
    fi

    say "installing ssltui $version"
    uv tool install --force --python '>=3.11' "$spec"

    tool_dir=$(uv tool dir 2>/dev/null || printf '%s' "$HOME/.local/share/uv/tools")
    bin_dir=$(uv tool dir --bin 2>/dev/null || printf '%s' "$HOME/.local/bin")
    say "installed: $tool_dir/ssltui (isolated venv)"
    say "command:   $bin_dir/ssltui -> $tool_dir/ssltui/bin/ssltui"
    case ":$PATH:" in
        *":$bin_dir:"*) ;;
        *) say "note: $bin_dir is not on your PATH — run 'uv tool update-shell' or add it manually" ;;
    esac

    cat <<EOF

  Get started:   ssltui                 (launch the TUI, press 'i' to init the CA)
  Status:        ssltui status
  API/dashboard: ssltui serve           (needs the 'api' extra, installed by default)

  Nightly renewal via cron (crontab -e):
    0 3 * * * $bin_dir/ssltui renew >> \$HOME/.local/share/ssltui/renewal.log 2>&1

  Upgrade: re-run this installer.   Uninstall: uv tool uninstall ssltui

  ssltui is for local development and private networks only — use
  Let's Encrypt or a commercial CA for public TLS.
EOF
}

main "$@"
