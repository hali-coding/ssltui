# Changelog

## [0.4.0](https://github.com/hali-coding/ssltui/compare/v0.3.1...v0.4.0) (2026-12-31)


### Features

* choose local or S3 storage in the init dialog ([#34](https://github.com/hali-coding/ssltui/issues/34)) ([3c5cd6b](https://github.com/hali-coding/ssltui/commit/3c5cd6b610ecdee03cab23179f65efd09eda2d19))
* optionally keep the CA in S3-compatible storage ([#32](https://github.com/hali-coding/ssltui/issues/32)) ([f5b39c0](https://github.com/hali-coding/ssltui/commit/f5b39c00112a77a003b69bbedd0330243a1c7bc1))


### Bug Fixes

* keep certs when renewal fails and other bugs from the initial review ([#30](https://github.com/hali-coding/ssltui/issues/30)) ([8e57838](https://github.com/hali-coding/ssltui/commit/8e578380cba7e7c5f1c3dea2c1f90ec421dd64d1))

## [0.3.1](https://github.com/hali-coding/ssltui/compare/v0.3.0...v0.3.1) (2026-12-14)


### Bug Fixes

* ask for confirmation before revoking from the detail view ([c307284](https://github.com/hali-coding/ssltui/commit/c3072847b2ecc6232c40ee63250cdd7ce9e2f369))
* CLI key audit, CRL downloads, database locking and revoke confirmation ([527c129](https://github.com/hali-coding/ssltui/commit/527c129ba73e75cb48019de058d548776dab3c35))
* record private key exports from ssltui get in the audit log ([2e05840](https://github.com/hali-coding/ssltui/commit/2e05840d93931d2bd2de834e521c950aa6b806ab))
* retry switching the database to WAL when it is locked ([7d716a3](https://github.com/hali-coding/ssltui/commit/7d716a33fbb7aea89b129e3d61bfb764c61c9f63))
* serve only the current CRL and redirect / to the dashboard ([da959b9](https://github.com/hali-coding/ssltui/commit/da959b9f2a6442f9fd323d39374a7afa883f1143))


### Documentation

* favour the deploy.halicode.com installer and refresh docs ([3558c61](https://github.com/hali-coding/ssltui/commit/3558c61f296f709da2da1e2bb8b123a5cb6d3aee))
* favour the deploy.halicode.com installer and refresh docs ([ca24c67](https://github.com/hali-coding/ssltui/commit/ca24c675261060738a89dca4842ce4373aeaaa89))

## [0.3.0](https://github.com/hali-coding/ssltui/compare/v0.2.0...v0.3.0) (2026-12-14)


### Features

* publish version-stamped installer to deploy.halicode.com ([20ae78b](https://github.com/hali-coding/ssltui/commit/20ae78b599fcabb37ee6e4a06daf89825cb3e931))
* publish version-stamped installer to deploy.halicode.com ([85fbf28](https://github.com/hali-coding/ssltui/commit/85fbf2862b143dce6eb22a99091c4d8f1b83d1a9))

## [0.2.0](https://github.com/hali-coding/ssltui/compare/v0.1.0...v0.2.0) (2026-12-14)


### Features

* add release-please and one-line installer ([a7eaf54](https://github.com/hali-coding/ssltui/commit/a7eaf545183283c78b98d2ab253182b438daed35))
* add release-please release process and one-line installer ([d6dbd2c](https://github.com/hali-coding/ssltui/commit/d6dbd2c8dddee07edf08e496ea07126bcec15220))
