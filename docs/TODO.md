# TODO

## Packaging & distribution

The supported install path is the one-line installer at
`https://deploy.halicode.com/ssltui.sh` (see the
[README](../README.md#install)). The release workflow publishes it and attaches a
wheel and sdist to each GitHub release. The items below are optional additions.

### Publish to PyPI

- [ ] Publish to PyPI so `pip install ssltui` works (with the optional API extra:
      `pip install "ssltui[api]"`).
  - [ ] Register the `ssltui` name on PyPI / TestPyPI.
  - [ ] Add a `uv publish` step to the existing release workflow
        (`.github/workflows/release-please.yaml`).
  - [ ] Verify metadata renders on the PyPI page (README, license, project URLs).
- [ ] Mention PyPI in the README as an alternative to the installer.
- [ ] Pin/declare a minimum `openssl` expectation in the docs (runtime dependency,
      not a Python package).

### Run as a standard Linux command (future)

Goal: `ssltui` behaves like a first-class system tool, not just a Python entry point.

- [ ] Ship via system package managers so it lands on `$PATH` natively:
  - [ ] Distro packages — `.deb` / `.rpm`, and an AUR entry.
  - [ ] Explore a self-contained binary (e.g. `pyinstaller` / `shiv` / `zipapp`)
        so it runs without a managed Python environment.
- [ ] Provide a man page (`man ssltui`) and shell completions (bash/zsh/fish).
- [ ] Optional `systemd` user units for the API/dashboard serve mode and a
      timer-based alternative to the cron renewal entry.
