---
layout: default
title: Install
description: "Install trustprune 1.1.0 from GitHub release binaries, go install, or a source build on macOS, Linux, and Windows."
nav_order: 2
redirect_from:
  - /install/
---

# Install
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

The current release is **v1.1.0**. Building requires **Go 1.27**.


## Release binaries

Download a pre-built binary from the [latest release](https://github.com/adamdecaf/trustprune/releases).

Release archives include `trustprune` binaries for Linux, macOS, and Windows (amd64 and arm64).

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

`@latest` installs the latest tag (`v1.1.0`). Use `@master` for unreleased work. That installs a binary named `trustprune` (Go uses the last path element).

## Build from source

```bash
git clone https://github.com/adamdecaf/trustprune.git
cd trustprune
make build          # vet + unit tests + ./trustprune
```

Useful test targets:

```bash
make check                 # vet + unit tests under ./pkg and .
make test                  # check + Docker-backed integration when available
MOCKED=true make test      # skip Docker-backed tests
```

After installing, see [Usage](usage.md) for every command and flag.

[← Home](index.md)
