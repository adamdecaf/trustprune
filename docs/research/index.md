---
layout: default
title: Research
description: "Research notes on Android, iOS, and PDF-reader trust stores, and what trustprune can and cannot change there."
has_children: true
has_toc: false
nav_order: 11
---

# Research

Notes on trust stores that trustprune does not fully manage on the host. They complement the support table on [Platforms](../platforms.md).

- [Android](android.md) — system and user CA stores; `--app android` is guide only
- [iOS](ios.md) — trusted roots and configuration profiles; there is no live `--app ios` store
- [PDF readers](pdf-readers.md) — Poppler, Okular, Acrobat, Foxit, and related signing-trust stores

Related papers, including [On Removing Unused Certificates](../papers/on-removing-unused-certs.pdf), are collected under [Papers](../papers/).
