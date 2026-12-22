---
layout: default
title: Commercial Support
description: "Commercial support, advisory, and compliance inquiries for trustprune: preparing Linux, macOS, Windows, Java, Chrome, and Firefox trust stores for root-program changes such as Chrome's 15 March 2027 P-256 CA distrust."
permalink: /support
redirect_from:
  - /support/
nav_order: 12
---

# Commercial Support
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

trustprune is open source under the [GNU General Public License v3.0 (GPLv3)](https://github.com/adamdecaf/trustprune/blob/master/LICENSE), and anyone can use it to list, back up, allowlist, and restore CA trust stores. Teams that want help planning or carrying out those changes across a fleet can contact us directly.

**Email: [support@trustprune.com](mailto:support@trustprune.com)**

Commercial support, advisory, and compliance inquiries are welcome now at that address.

## Chrome's 15 March 2027 P-256 CA distrust

Starting at 00:00 UTC on 15 March 2027, Chrome 164 and later will reject a TLS server certificate that chains to a root in the Chrome Root Store if any CA certificate in that chain has an ECDSA P-256 key. This is a Chrome policy; other root programs and system stores may not make the same change on the same date. See [Chrome will stop trusting P-256 CA keys on 15 March 2027](/2026/12/04/chrome-p256-ca-keys.html) for the announcement, the affected roots, and what site operators should check. For a step-by-step readiness guide, see [Chrome's 15 March 2027 P-256 CA distrust: readiness guide](/chrome-p256-2027).

For security and platform teams, the deadline is a concrete reason to review which roots and chains their systems depend on, and to test changes before they reach production. trustprune helps with that review:

The features below are on `master` but are not in the current release, v1.1.0. Until a release includes them, build from `master`.

- `list`, `chain`, and `connect -v` label a CA certificate that uses an ECDSA P-256 key as `p256-ca`.
- `allowlist --check` previews what an allowlist would remove or distrust without changing the store and does not need a backup.
- `allowlist --dry-run` previews the same changes only when the store has a backup, or when you also pass `--backup`.
- `allowlist --backup` takes a backup before changing a store, and `restore` rolls it back.
- `allowlist --verify-hosts` (with `--backup`) checks hosts against the updated store after the change and rolls back automatically if a host fails certificate verification. It supports the Linux platform store, `certifi`, `openssl`, `ssl`, `java`, and `freebsd`; other stores, such as Firefox and the macOS platform store, are a usage error (exit 2). See [Usage](/usage.html#allowlist).

## What we can help with

- **Trust store audits.** Inventory the roots trusted on Linux, macOS, Windows, and FreeBSD, and in application stores such as Java, Chrome, and Firefox, and identify which ones your services actually use.
- **Testing and rollout.** Plan dry runs, staged rollouts, backups, and rollback for allowlist changes across a fleet, including configuration management such as Ansible, Chef, and Puppet.
- **Preparation for root-program changes.** Assess exposure to changes such as Chrome's P-256 CA distrust and test the effect on internal and external TLS connections.
- **Commercial support and SLAs.** Support arrangements for teams that run trustprune in production.
- **Custom integrations.** Work on integrations with your deployment, inventory, or reporting tooling.
- **Compliance evidence and workflows.** Help producing records of what a trust store contained, what changed, and how it can be restored, and fitting trust store changes into your change-management process.

## What to include in your inquiry

A short description is enough to start. If you can, include:

- **Environment and platforms:** operating systems and versions, application stores (Java, Firefox, Chrome, and others), and how hosts are managed.
- **Fleet size:** roughly how many hosts, containers, or images are in scope.
- **Timeline and goals:** what you want to achieve, any deadlines such as 15 March 2027, and any compliance requirements.
- **Current state:** whether you already use trustprune, and any problems you have run into.

Please do not send private keys, keystore passwords, or other secrets.

## Open source support

For bugs and feature requests in the open source tool, use the [GitHub issue tracker](https://github.com/adamdecaf/trustprune/issues).
