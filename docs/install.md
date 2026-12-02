---
layout: default
title: Install
nav_order: 2
---

# Install
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

The current release is **v0.2.0**. Building requires **Go 1.27**.


## Renamed from cert-manage

The CLI is now `trustprune`. A `cert-manage` alias remains through 0.2.x. Release and local builds also publish `cert-manage-*` / a `cert-manage` symlink for compatibility. See the [README](https://github.com/adamdecaf/trustprune#renamed-from-cert-manage) for backup-path details.

## Release binaries

Download a pre-built binary from the [latest release](https://github.com/adamdecaf/trustprune/releases).

Release archives include `trustprune` binaries for Linux, macOS, and Windows (amd64 and arm64), plus `cert-manage` copies of the same binaries for the 0.2.x alias.

Cross-compile locally with Make (outputs under `bin/`):

```bash
make linux    # bin/trustprune-linux-$(GOARCH)
make osx      # bin/trustprune-osx-$(GOARCH)
make win      # bin/trustprune-$(GOARCH).exe
make dist     # all three
```

## go install

```bash
go install github.com/adamdecaf/trustprune@latest
```

`@latest` installs the latest tag (`v0.2.0`). Use `@master` for unreleased work. That installs a binary named `trustprune` (Go uses the last path element). `make build` also creates a local `cert-manage` symlink alias (supported through 0.2.x).

## Build from source

```bash
git clone https://github.com/adamdecaf/trustprune.git
cd trustprune
make build          # vet + unit tests + ./trustprune (+ cert-manage symlink)
```

Useful test targets:

```bash
make check                 # vet + unit tests under ./pkg and .
make test                  # check + Docker-backed integration when available
MOCKED=true make test      # skip Docker-backed tests
```

[← Home](index.md)
