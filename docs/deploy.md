---
layout: default
title: Deploying trustprune
description: "Use trustprune while building container images and machine images: Dockerfiles, minimal final images, offline root filesystems, and Packer."
parent: Guides
nav_label: "Deploy"
nav_order: 6
redirect_from:
  - /deploy/
---

# Deploying trustprune
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

This page shows how to prune a trust store while building an image, instead of on a running host. Configuration management on running hosts (Ansible, Chef, and Puppet) is covered under [Checking for pending changes](usage-allowlist.md#checking-for-pending-changes).

Changing a trust store can break TLS. Keep the allowlist in version control, and rebuild the image to roll back. The examples use a local `allowlist.yaml`. Pin a downloaded allowlist with `--sha256` or `--signature`/`--pubkey` (see [allowlist](usage-allowlist.md#allowlist)).

The shell commands in the examples are run by a test against fixture stores. The Dockerfiles and the Packer template themselves are not built by that test.

## Before you start

- **Install the binary.** There is no published container image yet ([#636](https://github.com/adamdecaf/trustprune/issues/636)). Copy a Linux release binary, or a binary from `make linux`, into the build. The Linux release binaries are statically linked, so they also run in a build stage that has no matching shared libraries.
- **Run as root, without prompts.** Image builds usually run as root, and nothing escalates then. `--no-escalate` makes trustprune fail instead of calling `sudo` or `su` if a step would need root. See [Non-interactive mode](usage.md#non-interactive-mode).
- **Back up.** `allowlist` refuses to change a store that has no backup. `--backup` takes one first, unless the newest backup already matches the store.
- **Backups stay in the home directory** of the user running trustprune, under `~/.trustprune/`. In a container build that is inside the image layer, so remove it in the same `RUN` if the finished image should not carry it. A backup removed from the image cannot be used to restore later; rebuild instead.
- **Exit codes.** `0` is success, `1` a runtime error, and `2` a usage error. `allowlist --check` exits `3` when a real run would remove or untrust a certificate. A `RUN` step, and a Packer shell provisioner by default, fails on any nonzero status, so do not use `--check` there unless the step handles exit `3`. See [Exit codes](usage.md#exit-codes).
- **Locally installed CAs.** On Debian, Ubuntu, Alpine, and Gentoo, `allowlist` prunes only `/usr/share/ca-certificates`, so CAs in `/usr/local/share/ca-certificates` remain trusted. If the image must not trust a local CA, remove its file and run `update-ca-certificates` before pruning.

## Debian or Ubuntu image

The official Debian container image does not include `ca-certificates`, and minimal Ubuntu images may not include it either. Install it before running trustprune, so there is a system store to prune. Install or upgrade packages that provide CA certificates before pruning, because a later package change can replace the pruned store.

Prune the system store inside the image while it is built:

```dockerfile
FROM debian:trixie
COPY trustprune-linux-amd64 /usr/local/bin/trustprune
COPY allowlist.yaml /etc/trustprune/allowlist.yaml
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN chmod 0755 /usr/local/bin/trustprune \
 && trustprune --no-escalate allowlist --file /etc/trustprune/allowlist.yaml --backup \
 && rm -rf /root/.trustprune
```

Ubuntu has the same layout: change the `FROM` line to an Ubuntu image such as `ubuntu:24.04` and keep the rest of the Dockerfile unchanged. Minimal Alpine images also need `RUN apk add --no-cache ca-certificates` before trustprune; Alpine then uses the same bundle path, `/etc/ssl/certs/ca-certificates.crt`. On a minimal Fedora image, install `ca-certificates` with `dnf` first if the image does not already have it.

The same command prunes the system store of a running container or host. To prune a PEM bundle instead, such as a vendored `cacert.pem`, use `--app openssl --bundle <path>`:

<!-- deploy-openssl-bundle:start -->
```sh
trustprune --no-escalate allowlist --app openssl --bundle ca-bundle.pem --file allowlist.yaml --backup
```
<!-- deploy-openssl-bundle:end -->

`discover` lists CA bundles and truststores under a path, which helps find vendored bundles that pruning the system store does not change:

```sh
trustprune discover /app
```

## Minimal final image

A final image with no shell or package manager, such as `scratch`, cannot run trustprune. Build the pruned bundle in an earlier stage and copy only the bundle:

```dockerfile
FROM debian:trixie AS roots
COPY trustprune-linux-amd64 /usr/local/bin/trustprune
COPY allowlist.yaml /allowlist.yaml
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN chmod 0755 /usr/local/bin/trustprune \
 && trustprune create --file /allowlist.yaml --out /ca-certificates.crt

FROM scratch
COPY --from=roots /ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY myapp /myapp
ENTRYPOINT ["/myapp"]
```

`create` only reads the store. It writes the trusted certificates that match the allowlist and refuses to write an empty bundle. Copy the bundle to the path the application in the final image reads. `/etc/ssl/certs/ca-certificates.crt` is the Debian and Ubuntu bundle path.

<!-- deploy-create-bundle:start -->
```sh
trustprune create --file allowlist.yaml --out ca-certificates.crt
```
<!-- deploy-create-bundle:end -->

## Extracted root filesystem

`--root <dir>` operates on an offline root filesystem directory, such as an extracted image, without running anything inside it. For the platform store, `allowlist --root` can change a Debian/Ubuntu/Alpine-style root. It refuses a Fedora/RHEL or Arch (p11-kit) root, although `list`, `backup`, and `create` can read one. Backups of a root are stored on the host that runs trustprune, not inside the root. See [Offline roots](backup-restore.md#offline-roots---root).

<!-- deploy-offline-root:start -->
```sh
trustprune --root rootfs allowlist --file allowlist.yaml --check
trustprune --root rootfs allowlist --file allowlist.yaml --backup
```
<!-- deploy-offline-root:end -->

Check the extracted root filesystem for an existing bundle, for example `rootfs/etc/ssl/certs/ca-certificates.crt`, before running these commands. If the root was created without `ca-certificates`, install that package into the root first; `--root` does not install packages.

The first command changes nothing. It exits `0` when the root already matches the allowlist and `3` when a real run would remove or untrust a certificate. Run it from a script that accepts both statuses.

## Packer

Before running trustprune, make sure the base machine image contains CA certificates, for example `/etc/ssl/certs/ca-certificates.crt` on Debian, Ubuntu, or Alpine. If a minimal base image does not, install `ca-certificates` in an earlier provisioner, using the package manager of that distribution. Run any package upgrades that replace the CA certificates before pruning the store.

A Packer shell provisioner runs commands in the machine image being built. Install trustprune and the allowlist first, for example with the file provisioner, then prune the system store:

```hcl
provisioner "shell" {
  inline = [
    "sudo trustprune allowlist --file /tmp/allowlist.yaml --backup",
  ]
}
```

Drop `sudo` if the provisioner already runs as root. Otherwise `sudo` needs to run without a password prompt, because the provisioner has no terminal to answer one. By default the shell provisioner treats only exit `0` as success (`valid_exit_codes`), so an `allowlist --check` that finds pending changes (exit `3`) fails the build unless `valid_exit_codes` includes `3`.

## Other stores

Pruning the system store does not change every application:

- Node.js uses its bundled Mozilla CA store unless it is started with `--use-openssl-ca`, or with `--use-system-ca` or `NODE_USE_SYSTEM_CA=1`, which add the system store to the bundled store. `NODE_EXTRA_CA_CERTS` only adds certificates. See the [Node.js CLI documentation](https://nodejs.org/api/cli.html).
- Java reads its own `cacerts` keystore. Use `--app java`.
- Stores that trustprune does not manage yet are listed under [Future stores](platforms.md#future-stores).
