---
layout: default
title: Guides
description: "Guides for checking and changing CA trust stores on Linux, Java, Python, and Node.js, preparing for Chrome's P-256 changes, and deploying trustprune."
has_children: true
has_toc: false
nav_order: 8
redirect_from:
  - /guides/
---

# trustprune guides

These guides walk through common tasks: finding which certificate stores still trust a CA, removing a root CA from an application, and distributing a pruned trust store. Back up a store and preview changes with `--dry-run` before applying them.

## Distrust a certificate authority

- [Which stores still trust a distrusted CA?](check-trust-stores-after-ca-distrust.md): audit the operating system and application stores after browsers or a vendor distrust a CA.
- [Remove a root CA on Linux](https://trustprune.com/2026/12/02/how-to-distrust-a-root-ca-on-linux-debian-ubuntu-rhel-arch.html): disable one bundled root on Ubuntu, Debian, RHEL, or Arch.
- [Remove a root CA from Java cacerts](java-cacerts-distrust-ca.md): change a Java trust store or create a separate one for an application.
- [Remove a root CA from Python certifi](python-certifi-distrust-ca.md): update certifi, remove a CA from its bundle, or create a separate PEM bundle.
- [Check root certificates on iPhone](research/ios.md): check trusted certificates in iOS settings and configuration profiles.

## Applications, browsers, and deployment

- [Node.js trust stores](nodejs.md): configure Node.js to use a pruned or alternate set of trusted CAs.
- [Chrome P-256 2027 readiness](/chrome-p256-2027): check certificate chains ahead of Chrome's planned distrust of P-256 CA keys.
- [Deploying trustprune](deploy.md): prune trust stores in container and machine image builds.

For a first walkthrough, see [Basics](basics.md). For command options, see [Usage](usage.md).
