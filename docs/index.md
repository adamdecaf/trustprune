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

trustprune shows you exactly which CAs each store trusts, and lets you preview and apply changes with a backup taken first. If something breaks, `restore` rolls the change back. With `allowlist --verify-hosts` and `--backup`, trustprune checks hosts against the updated store after the change and rolls back automatically if a host fails certificate verification. These options are included in the current release, v1.2.0. Host verification supports the Linux platform store, `certifi`, `openssl`, `ssl`, `java`, and `freebsd`; other stores, such as Firefox and the macOS platform store, are a usage error.

> **Chrome's 15 March 2027 P-256 CA distrust deadline.** Starting at 00:00 UTC on 15 March 2027, Chrome 164 and later will reject a TLS server certificate that chains to a root in the Chrome Root Store if any CA certificate in that chain has an ECDSA P-256 key ([readiness guide](/chrome-p256-2027), [details](/2026/12/04/chrome-p256-ca-keys.html)). Use trustprune to audit and test your trust stores ahead of root-program changes. For help with audits, fleet rollouts, commercial support, or compliance evidence, see [Commercial Support & Compliance](/support) or email [support@trustprune.com](mailto:support@trustprune.com).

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
| [Commercial Support](/support) | Commercial support, advisory, and compliance inquiries |
| [Guides](guides.md) | Task guides for checking, changing, and deploying certificate trust stores |
| [Why this matters](why.md) | Research and CA incidents that motivate the tool |
| [Blog](blog.md) | Posts |
| [Deploying trustprune](deploy.md) | Container image builds, minimal final images, offline root filesystems, and Packer |
| [Papers](papers/) | Related research PDFs, including [On Removing Unused Certificates](papers/on-removing-unused-certs.pdf) |
| [Research](research/) | Android, iOS, and PDF-reader trust stores |
| [Node.js trust stores](nodejs.md) | Ways to make Node.js use a pruned or alternate trust store |
| [Which stores still trust a distrusted CA?](check-trust-stores-after-ca-distrust.md) | Check system and application certificate stores after a CA distrust |
| [Remove a root CA from Java cacerts](java-cacerts-distrust-ca.md) | Back up, preview, change, or create a separate Java trust store |
| [Remove a root CA from Python certifi](python-certifi-distrust-ca.md) | Back up, preview, change, or create a separate certifi PEM bundle |

## Source

- [GitHub repository](https://github.com/adamdecaf/trustprune)
- [Releases](https://github.com/adamdecaf/trustprune/releases)
- License: [GNU General Public License v3.0 (GPLv3)](https://github.com/adamdecaf/trustprune/blob/master/LICENSE)
