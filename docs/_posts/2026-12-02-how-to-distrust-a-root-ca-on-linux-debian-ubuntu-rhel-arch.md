---
layout: post
title: "Remove a root CA on Ubuntu, Debian, RHEL, Arch"
heading: "How to distrust a root CA on Linux (Debian, Ubuntu, RHEL, Arch)"
description: "Disable a bundled root CA on Debian, Ubuntu, RHEL, or Arch, refresh the system bundle, and back up, preview, verify, and restore your changes."
date: 2026-12-02
nav_exclude: true
---

Most Linux how-tos for CA certificates explain how to *add* a private corporate root. This post is the other job: stop trusting a root the distribution already shipped, after a public distrust or an internal policy.

The system store is only one store. Firefox, Java, certifi, and (on Linux) Chrome's NSS database are separate. A change here does not update those clients. For a hostname-limited *copy* of a PEM bundle, see [A limited PEM bundle for a few hostnames](https://trustprune.com/2026/11/11/limited-pem-bundle-few-hostnames.html). Prefer a temporary file or a container while you are learning; do not point experiments at live `/etc` or `/usr` CA paths.

## Disable one bundled root CA

On Ubuntu and Debian, disable a root certificate by prefixing its entry in `/etc/ca-certificates.conf` with `!`. On RHEL, Fedora, and Arch, copy the certificate into the distribution's `blocklist` directory instead. These steps use the distribution's own tools and disable only the certificate you choose.

| Distribution | Disable one bundled root | Apply the change |
|--------------|--------------------------|------------------|
| Ubuntu, Debian | Prefix the root's line with `!` in `/etc/ca-certificates.conf` | `sudo update-ca-certificates` |
| RHEL, Fedora, Rocky Linux | Copy the root certificate to `/etc/pki/ca-trust/source/blocklist/` | `sudo update-ca-trust extract` |
| Arch Linux | Copy the root certificate to `/etc/ca-certificates/trust-source/blocklist/` | `sudo update-ca-trust extract` |

### Ubuntu example: disable one root and check the bundle

This example uses Actalis Authentication Root CA only to show the steps. Replace it with the root you actually want to disable, after checking which websites or services depend on it.

1. Find the certificate and check its name and SHA-256 fingerprint:

   ```bash
   grep -n Actalis /etc/ca-certificates.conf
   openssl x509 -in /usr/share/ca-certificates/mozilla/Actalis_Authentication_Root_CA.crt -noout -subject -fingerprint -sha256
   ```

2. Back up the configuration file, then open it:

   ```bash
   sudo cp /etc/ca-certificates.conf /etc/ca-certificates.conf.bak
   sudoedit /etc/ca-certificates.conf
   ```

3. Change only that certificate's line:

   ```text
   mozilla/Actalis_Authentication_Root_CA.crt
   ```

   to:

   ```text
   !mozilla/Actalis_Authentication_Root_CA.crt
   ```

4. Apply the change:

   ```bash
   sudo update-ca-certificates
   ls -l /etc/ssl/certs/Actalis_Authentication_Root_CA.pem
   ```

   After the refresh, the symlink for that root in `/etc/ssl/certs` is removed, so `ls` reports that the file does not exist. The original file remains in `/usr/share/ca-certificates`. If you added the same certificate yourself under `/usr/local/share/ca-certificates`, that copy is still trusted separately.

### RHEL, Fedora, and Arch: add one root to the blocklist

Save a single PEM certificate for the root you want to distrust as `root.pem`. If you need to obtain it from the system store, `trust extract --format=x509-directory --filter=ca-anchors /tmp/ca-anchors` writes the trusted anchors to a directory; select the file for the root you want and check its fingerprint.

Each blocklist file is named after the certificate's lowercase SHA-256 fingerprint, followed by `.pem`, so you can distrust several roots without overwriting earlier ones. `cp -n` does not replace an existing file.

On RHEL, Fedora, and Rocky Linux:

```bash
fp=$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[ -n "$fp" ] &&
sudo mkdir -p /etc/pki/ca-trust/source/blocklist &&
sudo cp -n root.pem "/etc/pki/ca-trust/source/blocklist/$fp.pem" &&
sudo update-ca-trust extract
```

On Arch Linux:

```bash
fp=$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[ -n "$fp" ] &&
sudo mkdir -p /etc/ca-certificates/trust-source/blocklist &&
sudo cp -n root.pem "/etc/ca-certificates/trust-source/blocklist/$fp.pem" &&
sudo update-ca-trust extract
```

To check that the certificate is distrusted, run `trust list --filter=blocklist` and look for it. To undo the change, save that certificate as `root.pem` and run the commands for your distribution. They remove only that certificate's blocklist file. On RHEL, Fedora, and Rocky Linux:

```bash
fp=$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[ -n "$fp" ] && sudo rm "/etc/pki/ca-trust/source/blocklist/$fp.pem" && sudo update-ca-trust extract
```

On Arch Linux:

```bash
fp=$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[ -n "$fp" ] && sudo rm "/etc/ca-certificates/trust-source/blocklist/$fp.pem" && sudo update-ca-trust extract
```

## The system store is not the only store

On Linux, programs that use the operating system's CA bundle typically read a file generated from a CA directory — `/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu, or the `tls-ca-bundle.pem` that `update-ca-trust` writes on RHEL, Fedora, and Arch. Browsers, language runtimes, and some language packages often keep their own lists:

- Firefox uses an NSS profile under `~/.mozilla/firefox` (or `$XDG_CONFIG_HOME/mozilla/firefox`).
- Java uses `cacerts` under `JAVA_HOME`.
- Python certifi uses its own `cacert.pem` (a distro-patched certifi may point at the system bundle).
- Chrome on Linux can use an NSS database at `~/.pki/nssdb`.

[Platforms](https://trustprune.com/platforms.html) has discovery paths and support levels. Do not assume a system allowlist has updated every client.

The Debian/Ubuntu mechanism and the RHEL/Arch mechanism are not interchangeable. Do not copy a blocklist path from one family onto the other, and do not hand-edit the generated bundle (`ca-certificates.crt` or `tls-ca-bundle.pem`). That file is output; the next refresh will rebuild it.

## Where each family keeps CA trust

### Debian, Ubuntu, and the `update-ca-certificates` layout

Debian and Ubuntu (Alpine and Gentoo use a similar layout) ship CA files under `/usr/share/ca-certificates`. Local additions go in `/usr/local/share/ca-certificates`. `/etc/ca-certificates.conf` lists which shipped certificates are enabled. [update-ca-certificates(8)](https://manpages.debian.org/trixie/ca-certificates/update-ca-certificates.8.en.html) reads that file, installs the selected certificates into `/etc/ssl/certs`, and writes the concatenated bundle `/etc/ssl/certs/ca-certificates.crt`.

To disable a CA *you* did not add — a root the `ca-certificates` package shipped — the documented interface is the configuration file, not the generated bundle. Prefix the certificate's path with `!` in `/etc/ca-certificates.conf`, or run `sudo dpkg-reconfigure ca-certificates` and deselect it, then run `sudo update-ca-certificates`. Lines beginning with `!` deselect and deactivate that CA. [README.Debian](https://sources.debian.org/src/ca-certificates/20250419/debian/README.Debian/) describes the same `dpkg-reconfigure` flow.

A package update can put a shipped certificate back into play if configuration is reset or a new file is enabled. There is no guarantee a distrust survives the next `ca-certificates` upgrade.

### Fedora, RHEL, and Rocky (`update-ca-trust`, `source/blocklist`)

RHEL, Fedora, CentOS, and Rocky use the p11-kit system-wide trust store. [Red Hat's RHEL 9 documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/securing_networks/using-shared-system-certificates_securing-networks) places trust anchors in `/etc/pki/ca-trust/source/anchors/` (or the lower-priority `/usr/share/pki/ca-trust-source/anchors/`) and distrusted certificates in `/etc/pki/ca-trust/source/blocklist/` (or `/usr/share/pki/ca-trust-source/blocklist/`). Settings under `/etc/pki/ca-trust/` take priority over `/usr/share/pki/ca-trust-source/`. After a change, run `update-ca-trust` (or `update-ca-trust extract`). The extracted TLS bundle is `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`.

The same document describes the `trust` command from p11-kit: `trust list` lists anchors and certificates; `trust anchor /path/to/certificate.crt` stores an anchor; `trust anchor --remove` removes one by path or PKCS#11 id. Putting a PEM in the *blocklist* directory is the layout for distrusting a certificate; `trust anchor --remove` is the documented way to remove an anchor you added. They are not the same operation.

Do not edit files under `extracted/`. `update-ca-trust` regenerates them.

### Arch (`update-ca-trust`, `/etc/ca-certificates/trust-source/blocklist`)

Arch uses the same p11-kit model with different paths. [update-ca-trust(8)](https://man.archlinux.org/man/update-ca-trust.8) and the [ArchWiki TLS page](https://wiki.archlinux.org/title/Transport_Layer_Security) put high-priority sources under `/etc/ca-certificates/trust-source/`: anchors in `anchors/`, distrust in `blocklist/`. Lower-priority packaged sources live under `/usr/share/ca-certificates/trust-source/`. The extracted bundle is `/etc/ca-certificates/extracted/tls-ca-bundle.pem`. After changing a trust-source directory, run `update-ca-trust` or `update-ca-trust extract`. Certificates in the system `blocklist/` directory are treated as distrusted for all purposes.

The `trust` utility is available here too (`trust list`, `trust anchor`). The Debian `update-ca-certificates` command and `/etc/ca-certificates.conf` are not this layout.

trustprune picks the first CA directory whose bundle file exists, in this order: Fedora/RHEL/Rocky, then Arch, then Debian/Ubuntu/Alpine/Gentoo. Fedora and Arch often also ship `/etc/ssl/certs/ca-certificates.crt` as a compatibility symlink, which is why the unique bundle paths are checked first. Details are in [Platforms](https://trustprune.com/platforms.html).

## Audit the current store

Install current trustprune (`v1.0.0`) if you want one CLI for this; see [Install](https://trustprune.com/install.html). [Basics](https://trustprune.com/basics.html) and [Usage](https://trustprune.com/usage.html) cover the commands. Listing does not change the store.

```bash
trustprune apps
trustprune list --count
trustprune list
```

On p11-kit systems you can also run `trust list`. On Debian and Ubuntu, `/etc/ca-certificates.conf` is the enabled-set. Neither is a complete view of Firefox, Java, or certifi.

On Windows, the platform store is list-only: `allowlist` and `backup` do not write to it. That does not apply to the Linux platform store, which supports those operations.

## Distrust a root without hand-editing the bundle

### Backup first

Allowlisting refuses to write if the store has no backup ([Backup and restore](https://trustprune.com/backup-restore.html)). Linux platform backups are a mirror of the live CA *directory* under `~/.trustprune/linux/trustprune-backup-YYYYMMDDTHHMMSSZ/`.

```bash
trustprune backup --dry-run
trustprune backup
```

Refresh tools (`update-ca-certificates` or `update-ca-trust`) and copies into root-owned paths escalate with `sudo` when `sudo` is on `PATH`, otherwise `su`. A process that is already root runs the command directly. Exact behavior is on [Platforms](https://trustprune.com/platforms.html).

### `--dry-run`, then allowlist

An allowlist is a list of SHA-256 fingerprints to *keep* ([Allowlists](https://trustprune.com/allowlists.html)). Preview, then apply:

```bash
trustprune allowlist --file allowlist.yaml --dry-run
trustprune allowlist --file allowlist.yaml
```

On Fedora, RHEL, Rocky, and Arch, allowlist writes distrust PEM overlays into the distro `blocklist` directory and runs `update-ca-trust`, so the extracted bundle is rebuilt from trust-source. On Debian and Ubuntu, it updates files under the CA directory and runs `update-ca-certificates`. That is not a substitute for editing `/etc/ca-certificates.conf` by hand; it is the tool's Debian-style remove path. A later package upgrade can restore vendor files. Do not assume the change survives the next OS or `ca-certificates` update.

`--dry-run` prints the plan and does not write. There is no complete coverage of every CA that might appear in some other store on the machine.

### Preview removing one root with trustprune

A trustprune allowlist names the CAs to **keep**. It removes or distrusts other certificates in the selected store, so putting one fingerprint in the allowlist file removes everything except that one. To remove one root with trustprune, write every other certificate's fingerprint to the file. With [`jq`](https://jqlang.org/), after saving the certificate you want to remove as `root.pem`: The commands first remove any existing `keep.json` in the current directory and stop if they cannot create a nonempty allowlist.

```bash
(
  set -o pipefail
  rm -f keep.json || exit 1
  fp=$(openssl x509 -in root.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  if [ -z "$fp" ]; then
    echo "Could not read a certificate fingerprint from root.pem." >&2
    exit 1
  fi
  if keep=$(trustprune list --format json | jq --arg drop "$fp" '{fingerprints: [.[] | select(.sha256 != $drop) | .sha256] | unique}') &&
     [ -n "$keep" ] &&
     printf '%s\n' "$keep" | jq -e '(.fingerprints | length) > 0' >/dev/null; then
    printf '%s\n' "$keep" > keep.json || { rm -f keep.json; exit 1; }
  else
    echo "Could not create a nonempty allowlist." >&2
    exit 1
  fi
  trustprune backup &&
  trustprune allowlist --file keep.json --dry-run -v
)
```

The `-v` preview marks each certificate as `keep` or `remove`. Review both groups. Built-in blocklists can cause the preview to remove additional certificates even when they are in your allowlist, so the result may differ by more than one root. If you only want to disable a single root, use your distribution's method above. To apply the previewed change, run `trustprune allowlist --file keep.json`.

On Debian and Ubuntu, `trustprune list` reads the active system bundle, while `trustprune allowlist` processes all vendor certificates in `/usr/share/ca-certificates`. Certificates you previously disabled in `/etc/ca-certificates.conf` are therefore missing from the generated `keep.json`, and applying it also removes those certificates from the vendor directory. To preserve such a certificate, get its fingerprint with `trustprune list --file /path/to/certificate.crt --format json` and add it to the `fingerprints` array in `keep.json` before previewing and applying; its `!` line in `/etc/ca-certificates.conf` keeps it disabled. If you already removed it this way, restore the backup taken before applying the allowlist before trying to re-enable it.

## Verify

A changed `--count` or a successful `connect` is not proof that the intended CA was distrusted. If the allowlist kept the target root and removed a different one, the count can still drop and a site can still connect. Record the target's SHA-256 before you apply the allowlist, then confirm it is absent from the resulting store:

```bash
trustprune list -v
trustprune list --count
trustprune connect https://example.com
```

`-v` / `--verbose` prints the full fingerprint in the table. `connect` uses the platform store unless you pass `--app`; it only tells you whether a given hostname still works.

## Roll back

Use restore only when you want the previous store back. Linux restore stages the backup into a sibling temporary directory, swaps it into place, and runs the distro refresh command. If refresh fails, it puts the previous tree back. The step-by-step swap is in [Backup and restore](https://trustprune.com/backup-restore.html).

```bash
trustprune restore --dry-run
trustprune restore
```

A Linux platform backup is a mirror of the live CA *directory* (`/usr/share/ca-certificates` on Debian and Ubuntu, `/etc/pki/ca-trust/source` on Fedora, RHEL, and Rocky, or `/etc/ca-certificates/trust-source` on Arch). It does not include `/etc/ca-certificates.conf`. If you disabled a CA with a `!` prefix in that file or with `dpkg-reconfigure ca-certificates`, `trustprune restore` does not undo that change. To re-enable the CA, remove the `!` prefix from the certificate's line in `/etc/ca-certificates.conf`, or reselect it with `sudo dpkg-reconfigure ca-certificates`, then run `sudo update-ca-certificates`.

## FAQ

### Will a package update bring a removed root CA back?

It can. Don't assume a change survives every upgrade. On Ubuntu and Debian, check that the root's line in `/etc/ca-certificates.conf` still starts with `!`, and check that its symlink is still absent from `/etc/ssl/certs`. On RHEL, Fedora, and Arch, check `trust list --filter=blocklist`. If you removed files from the CA directory with trustprune, a later package upgrade can restore those vendor files; `trustprune allowlist --file keep.json --check` tells you whether applying the same allowlist would change the store again, without writing anything.

### How do I restore a removed root CA?

Undo the change the same way you made it:

- **Ubuntu or Debian configuration:** remove the `!` from the certificate's line in `/etc/ca-certificates.conf` and run `sudo update-ca-certificates`. If you restore the whole `/etc/ca-certificates.conf.bak` copy, you also undo any other edits made to that file after the backup.
- **RHEL, Fedora, or Arch blocklist:** delete `<sha256>.pem` from the `blocklist` directory, where `<sha256>` is that certificate's lowercase SHA-256 fingerprint without colons, then run `sudo update-ca-trust extract`. The other blocklist files remain in place. See [RHEL, Fedora, and Arch: add one root to the blocklist](#rhel-fedora-and-arch-add-one-root-to-the-blocklist) for the commands.
- **trustprune allowlist:** restore the backup you took before applying it, naming that backup explicitly:

  ```bash
  trustprune restore --backup ~/.trustprune/linux/trustprune-backup-YYYYMMDDTHHMMSSZ --dry-run
  trustprune restore --backup ~/.trustprune/linux/trustprune-backup-YYYYMMDDTHHMMSSZ
  ```

  Replace the example directory with the path `trustprune backup` printed. Without `--backup`, restore uses the latest backup. See [Roll back](#roll-back) for what a trustprune backup includes.

## What this does not change

A system-store allowlist does not update Firefox, Chrome's Linux NSS database, Java `cacerts`, or Python certifi. Use `--app firefox`, `--app chrome`, `--app java`, or `--app certifi` for those stores when they are supported. [Platforms](https://trustprune.com/platforms.html) is the support table.

The same split exists on macOS: Safari follows Apple's frameworks and Keychain, while git and curl read `/etc/ssl/cert.pem`. See [Why Safari blocked that CA but git and curl still trust it](https://trustprune.com/2026/12/02/why-safari-blocked-that-ca-but-git-and-curl-still-trust-it.html).

## Experiment on a copy or in a container, not on `/etc`

To practice on a PEM *copy* rather than the live system store, use `--app openssl --bundle` as in the [11 November post](https://trustprune.com/2026/11/11/limited-pem-bundle-few-hostnames.html). Pointing `allowlist` at the real CA directory is a privileged change. Back up first, and keep a known-good backup until the machine still reaches the sites and tools you need.

Changing CA trust stores can break TLS, cut off access and reduce security, so back up first and proceed at your own risk. trustprune is provided as is, with no warranty, under the GNU General Public License v3.0 (GPLv3), and its authors and contributors accept no liability.
