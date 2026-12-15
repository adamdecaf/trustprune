# Roadmap

[v1.1.0](https://github.com/adamdecaf/trustprune/releases/tag/v1.1.0) shipped on 4 December 2026, after [v1.0.0](https://github.com/adamdecaf/trustprune/releases/tag/v1.0.0) and [v0.2.0](https://github.com/adamdecaf/trustprune/releases/tag/v0.2.0) on 2 December 2026. This file is the plan for the next release. It is not a promise that a prune is harmless, that every CA is covered, or that a change will survive an OS or package update.

The [v1.2.0 milestone](https://github.com/adamdecaf/trustprune/milestone/13) tracks the next release.

## Shipped in v1.0.0

Highlights; the full list is in [CHANGELOG.md](CHANGELOG.md) and on the [v1.0.0 release](https://github.com/adamdecaf/trustprune/releases/tag/v1.0.0).

- List, backup, allowlist, restore, and related commands on Linux, macOS, and Windows, with application stores documented in [Platforms](https://trustprune.com/platforms.html). The Windows platform store is still list-only: allowlist, backup, add, and restore do not change it.
- Three hosted [baseline allowlists](https://trustprune.com/allowlists.html#baseline-allowlists): [mozilla-included.yaml](https://trustprune.com/downloads/allowlists/mozilla-included.yaml), [web.yaml](https://trustprune.com/downloads/allowlists/web.yaml) (a large Tranco sample, not a full top-1-million scan), and [top1m.yaml](https://trustprune.com/downloads/allowlists/top1m.yaml) (a complete Tranco top-1-million scan).
- Built-in blocklists and a denylist (Mozilla `certdata.txt` and OneCRL, Apple blocked certificates, Chromium, CCADB, Microsoft disabled roots, and a hand-curated denylist).

## Shipped in v1.1.0

The focused item was listing the Chrome Root Store on macOS and Windows ([#539](https://github.com/adamdecaf/trustprune/issues/539)). The release also carried the FreeBSD system store, explicit errors for unsupported Windows platform operations, and the cleanup of unfinished code paths. See the 1.1.0 section of [CHANGELOG.md](CHANGELOG.md) and the [v1.1.0 release](https://github.com/adamdecaf/trustprune/releases/tag/v1.1.0).

## v1.2.0

Work already on `master` includes CA labeling for ECDSA P-256 keys, the [4 December 2026 blog post](https://trustprune.com/2026/12/04/chrome-p256-ca-keys.html) on Chrome's planned P-256 CA distrust, `allowlist --strict`, and `allowlist --strict-keys`.

1. **Finish the remaining baseline-allowlist work** ([#156](https://github.com/adamdecaf/trustprune/issues/156) is the tracker).
   - [Ship a full top-1-million web baseline](https://github.com/adamdecaf/trustprune/issues/536) is done: the completed scan is published as [top1m.yaml](docs/downloads/allowlists/top1m.yaml) (#630).
   - There is no suitable public, redistributable observed-scan or Censys dataset to ship as another baseline. That finding is documented under [Observed-scan lists](docs/allowlists.md#observed-scan-lists).
   Hosted baselines will ship unsigned, with published checksums. Signing is not planned.
2. **Submit trustprune to awesome lists** ([#406](https://github.com/adamdecaf/trustprune/issues/406)). Version tags exist now, so this is unblocked. Actual submissions are a separate task; recheck each list's rules (including star minimums) at submission time.

There were no open user-reported product bugs to put ahead of this list when the milestones were set.

## Later, not in v1.1.0 or v1.2.0

These stay open and are not scoped to a milestone:

- Web UI improvements ([#140](https://github.com/adamdecaf/trustprune/issues/140)) — unscoped
- Windows platform backup and restore ([#556](https://github.com/adamdecaf/trustprune/issues/556), [#235](https://github.com/adamdecaf/trustprune/issues/235))
- Windows platform add and allowlist ([#557](https://github.com/adamdecaf/trustprune/issues/557))
- Darwin backup and restore of System.keychain trust overrides ([#559](https://github.com/adamdecaf/trustprune/issues/559))
