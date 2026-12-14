# Releasing ssltui

Releases are automated with [release-please](https://github.com/googleapis/release-please).

## How it works

1. Merge PRs into `main` using [Conventional Commits](https://www.conventionalcommits.org/)
   titles (squash merges use the PR title):
   - `fix: …` → patch bump
   - `feat: …` → minor bump
   - `feat!: …` or a `BREAKING CHANGE:` footer → major bump (minor while < 1.0)
   - `docs:`, `chore:`, `ci:`, `test:`, `build(deps):` → no release on their own
2. On every push to `main`, the **Release** workflow
   (`.github/workflows/release-please.yaml`) opens or updates a release PR
   (`chore(main): release X.Y.Z`). It bumps `pyproject.toml`,
   `ssltui/__init__.py` and `.release-please-manifest.json`, writes
   `CHANGELOG.md`, and a follow-up job refreshes `uv.lock` on that branch.
3. Merge the release PR when you want to ship. The workflow then:
   - tags `vX.Y.Z` and publishes a GitHub release with the changelog;
   - builds the wheel and sdist with `uv build`;
   - uploads them plus `install.sh` and `SHA256SUMS` to the release.

The one-line installer resolves the newest release from
`https://github.com/hali-coding/ssltui/releases/latest`, so it picks up the new
version as soon as the release is published.

## One-time repository setup

- **Settings → Actions → General → Workflow permissions**: enable
  *Allow GitHub Actions to create and approve pull requests*. Without it
  release-please cannot open the release PR.
- PRs created with the default `GITHUB_TOKEN` do not trigger other workflows, so
  `pr.yaml` (lint/tests) will not run on release PRs. If you want CI there,
  create a fine-grained PAT (contents + pull-requests: write), store it as a
  secret, and pass it as `token:` to `googleapis/release-please-action`.

## Forcing a specific version

Add a commit with a `Release-As: 1.0.0` footer, e.g.

```bash
git commit --allow-empty -m "chore: release 1.0.0" -m "Release-As: 1.0.0"
```

## Installer

```bash
curl -LsSf https://raw.githubusercontent.com/hali-coding/ssltui/main/install.sh | sh
SSLTUI_VERSION=v0.2.0 sh install.sh     # pin a release
SSLTUI_VERSION=main   sh install.sh     # track the main branch
SSLTUI_EXTRAS=""      sh install.sh     # TUI/CLI only, no Flask
```

It needs `openssl` and `curl` or `wget`, installs `uv` if missing, and runs
`uv tool install --force "ssltui[api] @ <tag source tarball>"`. Nothing needs root.
