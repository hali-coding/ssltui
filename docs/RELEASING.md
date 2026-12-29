# Releasing ssltui

Releases are automated with [release-please](https://github.com/googleapis/release-please).

## How it works

1. Merge PRs into `main` using [Conventional Commits](https://www.conventionalcommits.org/)
   titles (squash merges use the PR title):
   - `fix: …` → patch bump
   - `feat: …` → minor bump
   - `feat!: …` or a `BREAKING CHANGE:` footer → major bump (also below 1.0, so it releases 1.0.0)
   - `docs:`, `chore:`, `ci:`, `test:`, `build(deps):` → no release on their own
2. On every push to `main`, the **Release** workflow
   (`.github/workflows/release-please.yaml`) opens or updates a release PR
   (`chore(main): release X.Y.Z`). It bumps `pyproject.toml`,
   `ssltui/__init__.py` and `.release-please-manifest.json`, writes
   `CHANGELOG.md`, and a follow-up job refreshes `uv.lock` on that branch.
3. Merge the release PR when you want to ship. The workflow then:
   - tags `vX.Y.Z` and publishes a GitHub release with the changelog;
   - builds the wheel and sdist with `uv build` (reproducible via
     `SOURCE_DATE_EPOCH`);
   - stamps `install.sh` with the version (`STAMPED_VERSION`), so the
     published copy installs exactly that release;
   - uploads the wheel, sdist, stamped `install.sh` and `SHA256SUMS` to the
     release;
   - publishes the stamped installer to the shared R2 bucket as
     `https://deploy.halicode.com/ssltui.sh` (via pinned `wrangler`);
   - appends install instructions to the release notes.

Release runs are serialized (`concurrency: release`, never cancelled), since a
run in flight may already have tagged.

The unstamped `install.sh` in the repository resolves the newest release from
`https://github.com/hali-coding/ssltui/releases/latest` instead.

## One-time repository setup

- **Settings → Actions → General → Workflow permissions**: enable
  *Allow GitHub Actions to create and approve pull requests*.
- **Secrets** `CLOUDFLARE_API_TOKEN` (R2 write) and `CLOUDFLARE_ACCOUNT_ID`,
  and **variable** `R2_BUCKET` (`deploy`). A release without them fails at the
  publish step rather than leaving the short URL on the old version.
- Optional **secret** `RELEASE_PLEASE_TOKEN`: a PAT (contents + pull-requests:
  write), used to open the release PR and to push `uv.lock` to it. Without it
  the workflow falls back to `GITHUB_TOKEN`, and `pr.yaml` fails to start on
  release PRs until you re-run it by hand. There is no fallback for an
  expired token: the release workflow fails until you renew it.

## Forcing a specific version

Add a commit with a `Release-As: 1.0.0` footer, e.g.

```bash
git commit --allow-empty -m "chore: release 1.0.0" -m "Release-As: 1.0.0"
```

## Installer

```bash
curl -fsSL https://deploy.halicode.com/ssltui.sh | sh
```

Options go on the `sh` side of the pipe:

```bash
curl -fsSL https://deploy.halicode.com/ssltui.sh | SSLTUI_VERSION=v0.2.0 sh  # pin a release
curl -fsSL https://deploy.halicode.com/ssltui.sh | SSLTUI_VERSION=main sh    # track main
curl -fsSL https://deploy.halicode.com/ssltui.sh | SSLTUI_EXTRAS="" sh       # no Flask
```

To test installer changes before a release, run the repository copy with
`sh install.sh`; it takes the same variables.

It needs `openssl` and `curl` or `wget`, installs `uv` if missing, and runs
`uv tool install --force "ssltui[api] @ <tag source tarball>"`: a private venv
in `~/.local/share/uv/tools/ssltui/` plus a symlink at `~/.local/bin/ssltui`.
Nothing needs root.
