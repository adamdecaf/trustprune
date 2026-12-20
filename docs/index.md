---
layout: default
title: trustprune
description: >-
  A CLI to list, backup, allowlist, and restore CA trust stores on macOS, Linux, and Windows, and in apps such as Java, Firefox, and Chrome.
nav_order: 1
permalink: /
---

# trustprune

**Your machine trusts hundreds of Certificate Authorities by default. Most of them you have never heard of. One bad CA is enough to break HTTPS for everyone who trusts it.**

trustprune shows you exactly which CAs each store trusts, lets you preview and apply changes with a backup taken first, and rolls them back if something breaks.

> **Chrome's 15 March 2027 P-256 CA distrust deadline.** Starting at 00:00 UTC on 15 March 2027, Chrome 164 and later will reject a TLS server certificate whose chain includes a CA certificate with an ECDSA P-256 key ([details](/2026/12/04/chrome-p256-ca-keys.html)). Use trustprune to audit and test your trust stores ahead of root-program changes. For help with audits, fleet rollouts, commercial support, or compliance evidence, see [Commercial Support & Compliance](support.md) or email [support@trustprune.com](mailto:support@trustprune.com).

`trustprune` is a single CLI to **list**, **backup**, **allowlist** (distrust), **restore**, and **create** PEM bundles, Java truststores, or unsigned Apple configuration profiles from the CA trust stores on your platform and in apps such as Java, Chrome, and Firefox.

Trust should be earned, not defaulted.

## Quick start

```bash
# See what you currently trust
trustprune list
trustprune list --count
trustprune list --app java

# Always take a backup before changing trust
# Backups stored at `~/.trustprune/` or `~/Library/trustprune/` on Darwin
trustprune backup
trustprune backup --app java

# Keep only the CAs you want (requires a prior backup)
trustprune allowlist --file urls.yaml
trustprune allowlist --app java --file urls.yaml

# Roll back if something breaks
trustprune restore
trustprune restore --app java
```

## Pages

| Page | Contents |
|------|----------|
| [Install](install.md) | Release binaries, `go install`, build from source |
| [Usage](usage.md) | Every command and flag |
| [Platforms](platforms.md) | Platforms and apps, store paths, support status |
| [Backup and restore](backup-restore.md) | Where backups live, NSS file sets, safe swap/rollback |
| [Basics](basics.md) | Command walkthrough (list, add, backup/restore, connect) |
| [Allowlists](allowlists.md) | Allowlist format, generating from browser history, the Mozilla included-root baseline, and a Go `x509.CertPool` helper |
| [Commercial Support](support.md) | Commercial support, advisory, and compliance inquiries |
| [Why this matters](why.md) | Research and CA incidents that motivate the tool |
| [Blog](blog.md) | Posts |
| [Papers](papers/) | Related research PDFs, including [On Removing Unused Certificates](papers/on-removing-unused-certs.pdf) |
| [Research](research/) | Android, iOS, and PDF-reader trust stores |

## Source

- [GitHub repository](https://github.com/adamdecaf/trustprune)
- [Releases](https://github.com/adamdecaf/trustprune/releases)
- License: [Apache 2.0](https://github.com/adamdecaf/trustprune/blob/master/LICENSE)
