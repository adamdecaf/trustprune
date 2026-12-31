---
layout: default
title: Platforms
description: "Which operating systems and application trust stores trustprune can list or change, and which operations are list-only or guide-only."
nav_order: 7
redirect_from:
  - /platforms/
---

# Platforms and apps
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

Status matches what the code on `master` does today.

## Platforms

| Status | Platform | Store paths (as used in code) | Operations |
|--------|----------|-------------------------------|------------|
| **Supported** | Linux (Debian/Ubuntu/Alpine/Gentoo layout) | CA dir `/usr/share/ca-certificates`; add dir `/usr/local/share/ca-certificates` (created on add if missing; Gentoo often omits it); bundle `/etc/ssl/certs/ca-certificates.crt`; refresh `/usr/sbin/update-ca-certificates`. See [Gentoo wiki Certificates](https://wiki.gentoo.org/wiki/Certificates). | list, add, allowlist (Remove), backup, restore |
| **Supported** | Linux (Fedora/RHEL/CentOS/Rocky layout) | CA dir `/etc/pki/ca-trust/source`; add dir `/etc/pki/ca-trust/source/anchors`; bundle `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`; allowlist writes distrust PEMs to `/etc/pki/ca-trust/source/blocklist`; refresh `/usr/bin/update-ca-trust` | same |
| **Supported** | Linux (Arch layout) | CA dir `/etc/ca-certificates/trust-source`; add dir `/etc/ca-certificates/trust-source/anchors`; bundle `/etc/ca-certificates/extracted/tls-ca-bundle.pem`; allowlist writes distrust PEMs to `/etc/ca-certificates/trust-source/blocklist`; refresh `/usr/bin/update-ca-trust` | same |
| **Partial** | Darwin / macOS | System roots `/System/Library/Keychains/SystemRootCertificates.keychain` (SIP-protected); system keychain `/Library/Keychains/System.keychain`; login `~/Library/Keychains/login.keychain` (or `login.keychain-db`). CLI PEM bundle is a separate store: `--app ssl` → `/etc/ssl/cert.pem` (see Applications). | list, add, allowlist, backup, restore; system roots are not rewritten; backup records the login-keychain certificates and the admin trust settings (System.keychain overrides) as `admin-trust-settings.plist`, or `admin-trust-settings.absent` when there are none; restore re-applies that record (a backup with neither file keeps the earlier restore behavior) and honors `--backup` for the login-keychain backup path. `add` uses `security add-trusted-cert` on the login keychain and exits 1 if that command fails |
| **List-only** | Windows | Machine stores via PowerShell: `Cert:\LocalMachine\My`, `Root`, `Trust`, `CA`, `AuthRoot` | `list` only; `add`, `allowlist`, `backup`, and `restore` exit 1 with an error until they are implemented ([#557](https://github.com/adamdecaf/trustprune/issues/557) for add and allowlist, [#556](https://github.com/adamdecaf/trustprune/issues/556) for backup and restore) |
| **Supported** | FreeBSD 13, 14, and 15 | `certctl`-managed store. Hash links `/etc/ssl/certs`; refresh `/usr/sbin/certctl rehash`. 13 and 14 add to `<localbase>/share/certs` and write distrust PEMs to `<localbase>/etc/ssl/blacklisted`. 15 adds to `<localbase>/share/certs/trusted` and writes distrust PEMs to `<localbase>/share/certs/untrusted`. `<localbase>` is `sysctl -n user.localbase`, normally `/usr/local`. See [FreeBSD](#freebsd). | list, add, allowlist (Remove), backup, restore |

Linux picks the first `cadir` whose bundle file exists, in this order: Fedora/RHEL/Rocky, Arch, then Debian/Ubuntu/Alpine/Gentoo. Fedora and Arch also ship `/etc/ssl/certs/ca-certificates.crt` as a compatibility symlink, so their unique bundle paths are checked first. Backups of the Linux CA **directory** go under `~/.trustprune/linux/trustprune-backup-YYYYMMDDTHHMMSSZ/`. Refresh (`update-ca-certificates` / `update-ca-trust`) and root-owned file copies escalate with `sudo` when present on `PATH`, otherwise `su`; already-root processes run the command directly (issue #134).

### FreeBSD

`certctl(8)` reads certificate files from its trusted directories, drops any that an untrusted file also holds (matched by the certificate itself, not the file name), and rebuilds the hash links in `/etc/ssl/certs`. trustprune writes only two directories below `<localbase>` and then runs `certctl rehash`. It never edits or deletes anything under `/usr/share/certs`, which belongs to the base system.

| | FreeBSD 13 | FreeBSD 14 | FreeBSD 15 (C rewrite) |
|---|---|---|---|
| Trusted directories read | `/usr/share/certs/trusted`, `<localbase>/share/certs`, `<localbase>/etc/ssl/certs` | same as 13 | `/usr/share/certs/trusted`, `<localbase>/share/certs/trusted`, `<localbase>/share/certs` |
| Untrusted directories read | `/usr/share/certs/blacklisted`, `<localbase>/etc/ssl/blacklisted` | `/usr/share/certs/untrusted`, `<localbase>/etc/ssl/untrusted`, `<localbase>/etc/ssl/blacklisted` | `/usr/share/certs/untrusted`, `<localbase>/share/certs/untrusted`, and the legacy `/etc/ssl/blacklisted` |
| Files read | `*.pem`, `*.crt`, `*.cer`; the first certificate in each; no subdirectories | 14.0–14.2: same as 13. 14.3 and later 14.x: those names, every certificate in the file, and subdirectories | every file; every certificate in it; subdirectories too |
| `add` writes to | `<localbase>/share/certs` | `<localbase>/share/certs` | `<localbase>/share/certs/trusted` |
| `allowlist` writes to | `<localbase>/etc/ssl/blacklisted` | `<localbase>/etc/ssl/blacklisted` | `<localbase>/share/certs/untrusted` |
| Bundle | none; `/etc/ssl/cert.pem` comes from the `ca_root_nss` package | same as 13 | `certctl rehash` also writes `/etc/ssl/cert.pem` |

- `list` shows the certificates `certctl` trusts: the trusted directories minus anything an untrusted file holds. It does not read `/etc/ssl/cert.pem`.
- `add` writes `<sha256>.crt` into the add directory, then runs `certctl rehash`. A certificate that is already trusted prints `already present`. A certificate that an untrusted file holds is an error that names the file, because `certctl rehash` would skip it.
- `allowlist` writes each certificate it removes as `<sha256>.crt` into the distrust directory, then runs `certctl rehash`. `certctl untrust` alone does not last: the next `certctl rehash` forgets it unless the file also sits in an untrusted directory, which is why the files are written there. To trust a certificate again, delete its file there and run `certctl rehash`, or `restore` a backup.
- `backup` copies the add directory and the distrust directory to `~/.trustprune/freebsd/trustprune-backup-YYYYMMDDTHHMMSSZ/trusted` and `.../untrusted`. File symlinks are stored as the certificate content they point to. A snapshot is only used for restore after it is fully written. `restore` stages both copies, swaps them in, runs `certctl rehash`, and puts the old directories back if that fails, then runs `certctl rehash` again so `/etc/ssl/certs` (and on 15, `/etc/ssl/cert.pem`) is rebuilt from the restored inputs. It refuses before writing when there is no backup. Staging happens beside the directories, outside everything `certctl` reads. The bundle is not copied into the snapshot: 13 and 14 do not generate it, and on 15 `certctl rehash` rewrites it from the current inputs.
- `add`, `allowlist`, and `restore` need root, and `certctl` must be installed. Without root the error says to re-run with `sudo trustprune <command>`. `LOCALBASE`, `TRUSTPATH`, `UNTRUSTPATH` / `BLACKLISTPATH`, and `CERTDESTDIR` / `TRUSTDESTDIR` are read the same way `certctl` reads them. `DESTDIR` and `DISTBASE` are refused so the two sides cannot silently use different paths. If `certctl rehash` exits nonzero after it has already applied the change (which 13.x and 14.0–14.2 do when the last trusted file is skipped as untrusted), the command still succeeds. A real failure removes the files the run wrote, runs `certctl rehash` again to rebuild the hash links, and includes the command output.
- Any other release (12 or earlier, or 16 and later) exits 1 with a message that FreeBSD 13, 14, and 15 are supported.
- `--dry-run` prints the files and the `certctl rehash` step and changes nothing.

### iOS

There is no `--app ios` store and no silent add or remove of Apple's preinstalled roots. trustprune does not talk to a device over USB and does not read iOS backups.

`list --file profile.mobileconfig` lists certificate payloads in an unsigned XML or signed CMS/PKCS#7 configuration profile (the signature is not verified; binary plists need `plutil -convert xml1` first). `create --format mobileconfig` writes an unsigned profile that *adds* allowlisted roots; it does not remove preinstalled roots, does not sign the profile, and does not include private keys. After a manual install, SSL/TLS trust is enabled in Settings > General > About > Certificate Trust Settings.

On-device audit (Certificate Trust Settings and VPN & Device Management), a guided distrust path for *additional* roots, and the list of operations iOS cannot automate are in the [research note](research/ios.md).

## Applications

| Status | App (`--app`) | Store paths | Operations |
|--------|--------------|-------------|------------|
| **Supported** | `certifi` | Python certifi CA bundle. Discovery: `--store <cacert.pem>` override on list/backup/connect/restore/add/allowlist; then for each interpreter (`python3` then `python`; on Windows `python` then `python3` then `py`) try `import certifi; print(certifi.where())` and, before the next interpreter, that same interpreter's `pip._vendor.certifi`; then common `site-packages/certifi/cacert.pem` fallbacks. Distro-patched certifi may point at the system CA bundle. Backups record the bundle path; restore into a different path is refused unless `--force`. | list, add, allowlist (Remove), backup, restore, `--dry-run`; atomic sibling-temp install shared with `--app ssl`/`openssl` (refuse leftover `.restore-old`, refuse empty bundle, exclusive backup dirs under `certifi/<timestamp>/cacert.pem` plus a `source` file) |
| **Supported** | `java` | `cacerts` under `JAVA_HOME` (`lib/security/cacerts` or `jre/lib/security/cacerts`). Linux also probes `/usr/bin/java`, `/etc/alternatives/java`, `/usr/lib/jvm/default-jvm`. Darwin uses `/usr/libexec/java_home`, each `*/Contents/Home` under `/Library/Java/JavaVirtualMachines/`, and Homebrew OpenJDK prefixes. Windows requires a usable `JAVA_HOME` (no extra install-path probes). `--app java --store <cacerts>` overrides search for list, backup, connect, restore, add, and allowlist. A missing `cacerts` file, a directory where that file should be, or a wrong keystore password fails immediately with a distinct error (`ERROR: java keystore <path>: wrong password; set TRUSTPRUNE_JAVA_STOREPASS to the keystore password`; a file that is not a JKS or PKCS#12 keystore fails with `ERROR: java keystore <path>: not a JKS or PKCS#12 keystore`; the raw keytool text is printed only with `DEBUG=1`); `keytool` is invoked non-interactively (`-noprompt`, storepass via `-storepass` for the default `changeit` or `-storepass:env` for a custom `TRUSTPRUNE_JAVA_STOREPASS`) with a timeout and no stdin. Custom passwords are not placed on the keytool or sudo command line (JDK 6+ `-storepass:env`, with `sudo --preserve-env` when escalating). The keystore password defaults to `changeit`; set `TRUSTPRUNE_JAVA_STOREPASS` to override (value is trimmed; whitespace-only falls back to `changeit`; no other passwords are tried). `create --format jks` and `create --format pkcs12` write a new truststore with this password (custom values use `-storepass:env`, not argv) and do not modify the source store. On Linux, macOS, and FreeBSD, `allowlist` runs `keytool` directly to delete certificates when the current user can write the keystore (following a symlink to its target, which keeps its owner and permissions). If the keystore is not writable, it uses `sudo` as before, and an error from that command says that `keytool` ran with sudo; `--no-escalate` always runs directly. Backups record the keystore path; restore into a different path is refused unless `--force`. | list, add, allowlist, backup, restore |
| **Partial** | `chrome` | **Linux:** NSS DB at `~/.pki/nssdb`. **Darwin / Windows:** `--app chrome` lists the built-in [Chrome Root Store](#chrome-root-store-macos-and-windows), a snapshot shipped inside trustprune, and nothing else. | Full NSS ops on Linux when the DB exists, including the recorded-profile restore guard (a different path, or a backup with no recorded profile, is refused unless `--force`). On Darwin and Windows `list` and `connect` only: `add`, `allowlist`, `backup`, and `restore` exit 1 |
| **Partial** | `firefox` | The newest NSS profile whose name contains `default` (such as `*.default-release`) under `$XDG_CONFIG_HOME/mozilla/firefox` or `~/.mozilla/firefox` (Linux; `MOZ_LEGACY_HOME=1` checks the legacy dir first), `~/Library/Application Support/Firefox/Profiles` (Darwin), or `%APPDATA%\Mozilla\Firefox\Profiles` (Windows). Uses `cert9.db` or legacy `cert8.db`. | backup/restore of the profile files when a profile is found; the backup records that profile path and restore into a different path, or from a backup with no recorded path, is refused unless `--force`; list/add/allowlist via Mozilla certutil when a probe path exists (see NSS section) |
| **Partial** | `poppler` | NSS DB for pdfsig / poppler. `--store <dir>` is `-nssdir` and skips discovery. Otherwise the same lookup as poppler: the newest Firefox profile whose name contains `default` and has a regular non-empty `cert9.db` (cert8-only profiles are skipped) when `certutil -L -d sql:<dir>` succeeds, or when certutil cannot be found or run; a profile that fails that probe falls back to `~/.pki/nssdb` (a failed Firefox open does not try `/etc/pki/nssdb`); with no cert9 profile, `/etc/pki/nssdb` when it contains a regular non-empty `cert9.db` and that probe succeeds or certutil cannot be found or run, otherwise `~/.pki/nssdb`. Profile roots match Firefox (`$XDG_CONFIG_HOME` / `~/.config`, `MOZ_LEGACY_HOME`, `~/.mozilla/firefox`, Darwin `~/Library/Application Support/Firefox/Profiles`, Windows `%APPDATA%\Mozilla\Firefox\Profiles`). `apps` shows the chosen path only when that directory contains a regular non-empty `cert9.db`. `list` uses the same path. Built-in `libnssckbi` roots are listed. A root that exists only in that module is distrusted with a `p,p,p` override. | list, add, allowlist, backup, restore through the same NSS store as firefox; `--store` overrides the directory on list, backup, connect, restore, add, and allowlist. Allowlist refuses when this directory has no backup of its own and the newest backup was recorded for a different directory, unless `--force`. A root that exists only in `libnssckbi` is listed and distrusted with a `p,p,p` override |
| **Documented** | Evince / Papers | No `--app` name. **Papers** ([pps-poppler.c](https://gitlab.gnome.org/GNOME/papers/-/blob/18958ac9397bed07bb6c9a1d62331422c9fc0d95/libdocument/backend/pdf/pps-poppler.c) in [GNOME/papers](https://gitlab.gnome.org/GNOME/papers), checked at `18958ac9`, Nov 2026) calls `poppler_form_field_signature_validate_sync` and `poppler_set_nss_password_callback`. It leaves the NSS directory unset, so validation uses poppler's default database. The effective backend is `POPPLER_SIGNATURE_BACKEND` when that variable is set, otherwise the compile-time `DEFAULT_SIGNATURE_BACKEND` (the first backend built, with NSS first; [CryptoSignBackend.cc](https://gitlab.freedesktop.org/poppler/poppler/-/blob/master/poppler/CryptoSignBackend.cc)). When that backend is NSS, `--app poppler` is the host store, including `--store` as `-nssdir`. A sandboxed Papers install (for example Flatpak) can use a different `XDG_CONFIG_HOME` and therefore a different NSS database than host `--app poppler`; confirm that install's database path before relying on pruning. When that backend is GPG, Papers uses poppler's GPG store (`$GNUPGHOME`, default `~/.gnupg`; [GPGMECryptoSignBackend.cc](https://gitlab.freedesktop.org/poppler/poppler/-/blob/master/poppler/GPGMECryptoSignBackend.cc)). That case is report-only, the same as poppler's GPG backend: trustprune does not list or prune `trustlist.txt`. **Evince** ([ev-poppler.c](https://gitlab.gnome.org/GNOME/evince/-/blob/e822030005f22231052667d51398a84327004924/backend/pdf/ev-poppler.c) and [ev-form-field.c](https://gitlab.gnome.org/GNOME/evince/-/blob/e822030005f22231052667d51398a84327004924/libdocument/ev-form-field.c) in [GNOME/evince](https://gitlab.gnome.org/GNOME/evince), `main` at `e822030`, Oct 2026) maps `POPPLER_FORM_FIELD_SIGNATURE` onto a form field and has no signature-validation call ([bug 614929](https://bugzilla.gnome.org/show_bug.cgi?id=614929)). | Papers with an NSS backend on the host: the same list, add, allowlist, backup, and restore as `poppler` (a root that exists only in `libnssckbi` is listed and distrusted with a `p,p,p` override). Papers with a GPG backend: report only. Evince: nothing to prune. If Evince adds validation later, reopen [#391](https://github.com/adamdecaf/trustprune/issues/391). |
| **Partial** | `okular` | Okular poppler generator. Config is the KConfig merge of `$XDG_CONFIG_DIRS` (default `/etc/xdg` on Unix) with the user file `~/.config/okular-generator-popplerrc` or `$XDG_CONFIG_HOME/okular-generator-popplerrc` (`[Signatures]`; user keys win). Flatpak and other sandbox paths are **unverified**. Effective backend: `SignatureBackend` if set, else `POPPLER_SIGNATURE_BACKEND`, else NSS (poppler's usual compiled default; a prebuilt binary cannot read the host poppler default). `[$e]` values are environment-expanded; an unexpanded `SignatureBackend` refuses NSS operations. NSS with `UseDefaultCertDB=false` uses `DBCertificatePath` (a `file://` URL is converted to a filesystem path); otherwise the same NSS lookup as `poppler`. `list` shows that directory. GPG is report-only. `apps` marks NSS found when the chosen directory has a regular non-empty `cert9.db`, and GPG as `guide only` with PATH `GPG`. | NSS: list, add, allowlist, backup, restore through the same NSS store as poppler, including the recorded-profile restore/allowlist guards. GPG: report the backend and exit without changes |
| **Supported** | `openssl` | First existing path wins: `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, then LibreSSL when present (Homebrew `/usr/local/etc/libressl/cert.pem` and `/opt/homebrew/etc/libressl/cert.pem`, then the matching `certs` directories, then OpenBSD/Alpine `/etc/ssl/cert.pem`), then `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, Homebrew OpenSSL cert dirs (`/usr/local/etc/openssl/certs`, `/opt/homebrew/etc/openssl/certs`, and `openssl@3` / `openssl@1.1` variants), then `git config --get http.sslCAInfo` (best-effort). LibreSSL is present when `/usr/local/opt/libressl/bin/openssl` or `/opt/homebrew/opt/libressl/bin/openssl` exists, or when `openssl version` starts with `LibreSSL`. Darwin `/usr/bin/openssl` does not count. Darwin `/etc/ssl/cert.pem` is **not** an openssl default (use `--app ssl`). `--bundle <pem>` is an explicit PEM file and skips this search. Rehash: LibreSSL `openssl certhash <dir>` when that binary is selected; otherwise `c_rehash` (`/usr/bin/c_rehash`, Homebrew openssl prefixes). | list, add, allowlist (Remove), backup, restore, `--dry-run` for both PEM **files** (atomic sibling-temp install, refuse empty bundle) and OpenSSL **cert directories** (`*.pem`/`*.crt`, directory swap, `c_rehash` or LibreSSL `certhash` after add; rehash after remove/restore if available). `restore` / `restore --dry-run` with no backup exits 1 with `ERROR: no backup for openssl in …; run: trustprune backup --app openssl` (not a silent no-op). `--bundle <pem>` overrides discovery for list, add, allowlist, backup, restore, create, chain, and connect and must be an existing PEM file (cert directories stay on `--app openssl` without `--bundle`). PEM backups record that path in `source`. `--bundle` restore uses the newest backup recorded for that file and refuses a different path unless `--force`. Discovery restore (no `--bundle`) follows the discovered PEM (legacy backups with no `source` still match) and refuses a backup recorded for a different bundle unless `--force` |
| **Supported (Darwin)** | `ssl` | `/etc/ssl/cert.pem` — the PEM bundle curl, git, python3, ruby, perl, and openssl CLI tools read on macOS. Apple's keychain blocks do not apply here ([eMudhra / HT149555](https://support.apple.com/en-us/149555); see [Apple's PEM hand-edit](https://trustprune.com/2026/10/28/apple-pem-hand-edit-emudhra.html) for the interim workaround and its limits). Not available as a store on Linux/Windows. | list, add, allowlist (Remove), backup, restore, `--dry-run`; atomic sibling-temp install (copy aside to `.restore-old`, refuse leftover aside, exclusive backup dirs); list/add/allowlist parse negative-serial certs via a cryptobyte fallback (no GODEBUG); other unparsable PEM blocks get a stderr warning and are kept in original order on rewrite; warns when the live file differs from the last trustprune write (typical after a macOS update restores Apple's copy) |
| **Partial** | `acrobat` | Newest per-user `addressbook.acrodata` under `%APPDATA%\Adobe\Acrobat\<ver>\Security` (Windows) or `~/Library/Application Support/Adobe/Acrobat/<ver>/Security` (macOS). `DC` is newer than a numbered folder (`2024`, then `11.0`, then `10.0`). `apps` PATH is that file. Linux is not probed. The file format is **unverified**. | `apps` reports `found` when the file exists. `backup` and `restore` copy it unchanged and refuse while Acrobat, AcroRd32, or AdobeReader is running. `list` prints a read-only report of the AATL download, the EUTL download, and `iMSStoreTrusted` and exits 0. When no registry key, plist, or address book is found it exits 1 with `ERROR: acrobat: store not found: no Acrobat or Reader registry key, preferences plist, or address book` on stderr and prints nothing on stdout. `add`, `allowlist`, and `connect` print the pruning guide. The address book is not parsed. Listing its entries read-only was not attempted. `--store` is rejected. Registry and plist are not written |
| **Guide only** | `android` | No host store. `list --app android --file <dir> --allowlist <path>` reads a pulled cacerts directory. Mutating commands do not write to a device. | `apps` always reports `guide only` (PATH is `-`). `list --app android --file <dir> --allowlist <path>` prints a disable report. `add`, `allowlist`, `backup`, `restore`, `create`, and `connect` print Settings and adb steps and exit 1 without writing. `add`, `allowlist`, `backup`, and `restore` also accept `--dry-run` and print the same steps. `--store` is rejected |
| **Guide only** | `foxit` | Windows and macOS install of Foxit PDF Editor or Foxit PDF Reader (older PhantomPDF and Foxit Reader names too). `apps` PATH is that install. The Trusted Certificates file is **unverified**, so it is not a store path. Linux is not probed. | `apps` reports `guide only` when an install is found. `list`, `add`, `allowlist`, `backup`, `restore`, and `connect` print the pruning guide and exit 1. When no Foxit install is found, `list` exits 1 with `ERROR: foxit: store not found: no Foxit PDF Editor or Reader installation` and `connect` exits 1 with `ERROR: problem getting certs for "foxit": foxit: store not found: no Foxit PDF Editor or Reader installation`, instead of the guide, and both print the guide otherwise. They do not read or write Foxit trust data. `--dry-run` does not plan a change. `--store` is rejected |

### Acrobat

`--app acrobat` backs up and restores the Adobe Acrobat / Reader address book and reports AATL, EUTL, and Windows store trust settings. PDF signature trust in Acrobat is separate from the OS TLS store. trustprune copies `addressbook.acrodata` and prints how to change trust in the app. It does not list or prune entries in that file.

`apps` shows `found` when the file exists, with that path in PATH. A machine with no file shows `not-found`. On Linux and other systems the row is `not-found`: a current Acrobat build for Linux is **unverified**, and those systems are not probed.

#### Where the file is

Adobe documents the per-user folder as `C:\Users\<user>\AppData\Roaming\Adobe\Acrobat\DC\Security` on Windows and `/Users/<user>/Library/Application Support/Adobe/Acrobat/DC/Security` on macOS. The file name is `addressbook.acrodata`. Older versions use `11.0`, `10.0`, and `9.0` in place of `DC`.

trustprune lists the version directories under `Adobe\Acrobat` and keeps the newest one that has a regular `Security\addressbook.acrodata`. `DC` (any case) wins over every numbered folder, including a year folder such as `2024`. Numbered names compare as dotted integers, so `2024` beats `11.0` and `11.0` beats `10.0`. That order matches Adobe's address-book import search, which looks at `11.0`, then `10.0`, then `9.0`. Any other directory name is older than those. When two folders rank the same, the address book with the later modification time wins.

#### Backup and restore

`backup` copies the file into `acrobat/trustprune-backup-YYYYMMDDTHHMMSSZ/addressbook.acrodata` and records the live path in `source`. The bytes are unchanged. `restore` writes that copy back with the same sibling-temp swap as `--app ssl` (stage into `.restore-tmp`, copy the live file aside to `.restore-old`, rename over the destination). A backup recorded for a different path is refused unless `--force`. With no backup, restore refuses before any write.

Both refuse while a process image named Acrobat, AcroRd32, or AdobeReader is running (an `.exe` suffix matches). Quit those programs and run the command again. `--dry-run` prints the copy plan and does not write. It still refuses when one of those processes is running, and when the address book is missing.

#### Trust settings

`list` prints a read-only report and exits 0. When none of the searched stores (registry key, preferences plist, address book) is found it exits 1 instead (see below). It does not print certificates. `--count` and `--format` do not change that report.

The report names the AATL download (`cAdobeDownload` or `bLoadSettingsFromURL`), the EUTL download (`cEUTLDownload`), and Windows store trust (`iMSStoreTrusted`). `bLoadSettingsFromURL` of `0` is off and `1` is on. `iMSStoreTrusted` of `0x00` is none, `0x60` is signatures, and `0x62` is signatures and certified documents. A value that is absent is `not set`. trustprune does not apply Adobe's default when the value is missing.

On Windows the keys are read under `HKCU\Software\Adobe\Adobe Acrobat\<ver>\Security\cDigSig` and `HKCU\Software\Adobe\Acrobat Reader\<ver>\Security\cDigSig`. `iMSStoreTrusted` is taken from `cDigSig\cCustomDownload`, then from `cDigSig`, then from `Security\cASPKI\cMSCAPI_DirectoryProvider` ([PrefRef: Security](https://www.adobe.com/devnet-docs/acrobatetk/tools/PrefRef/Windows/Security.html)). The open uses a read-only registry access mask.

On macOS the same keys are read from `~/Library/Preferences/com.adobe.Acrobat.Pro.plist` and `~/Library/Preferences/com.adobe.Reader.plist` with `/usr/bin/defaults read`. Version hives such as `DC` and `11.0` are reported newest first, using the same order as the address book (`DC`, then a higher dotted number).

Linux and other systems are not probed for these settings.

When no registry key, no plist, and no address book are found, `list --app acrobat` exits 1 with `ERROR: acrobat: store not found: no Acrobat or Reader registry key, preferences plist, or address book`, the same as any other missing app store. A registry or plist read error is a different error. The registry and the plist are never written.

#### Pruning

`add`, `allowlist`, and `connect` print a guide and exit 1. They do not parse the address book. `allowlist` still requires a backup first; once one exists, it prints the guide and does not edit the file.

Trust comes from Trusted Identities in `addressbook.acrodata`. AATL and EUTL downloads load certificates into that same file. Remove a root in the app: **Preferences > Signatures > Identities & Trusted Certificates > More > Trusted Certificates**. Delete the certificate or clear its trust, then turn off the AATL and EUTL downloads in Trust Manager so an update does not add it back. The download interval is **unverified**.

On Windows, Windows Integration can also trust roots in the Windows certificate store. Turning it off stops that path. A copy already in the address book stays.

Listing address book entries read-only was not attempted. The file is treated as opaque. The address book format is **unverified**. trustprune does not rewrite it except to put a previous copy back on restore.

### Android

`--app android` is guide only. There is no install to probe on the computer, so `apps` always reports `guide only` and PATH is `-`. trustprune does not talk to a device and does not write to a pulled copy.

`list --app android --file <dir> --allowlist <path>` reads a pulled system cacerts or `cacerts-added` directory the same way `list --file <dir>` does and prints the certificates the allowlist (and the built-in denylist) would not keep, most important first, as a compact table (SUBJECT, REASON, DAYS, SHA-256 preview, LABELS) with a `N to disable of M` footer. REASON includes a recorded Mozilla distrust-after date when one exists. LABELS matches other `list` table output. Settings and adb steps print only with `-v`. `--format json` and `--count` are supported; other formats are usage errors. `--out` writes that report to a file. Denylist and blocklist hits come first, then certificates not in the allowlist, with user CAs above system CAs, then earlier expiry.

`add`, `allowlist`, `backup`, `restore`, `create`, and `connect` print those Settings and adb steps and exit 1. `add`, `allowlist`, `backup`, and `restore` also accept `--dry-run` and print the same steps. `--store` is rejected.

To disable a system CA: **Settings > Security > Encryption & credentials > Trusted credentials**, tap the certificate, and choose Disable. To uninstall a user CA, use the User tab and Uninstall. On a rooted device or emulator, `adb pull /system/etc/security/cacerts` or `adb pull /apex/com.android.conscrypt/cacerts` copies the store for the list report.

Store layout, network security config, and remaining follow-up are in the [research note](research/android.md).

### Foxit

`--app foxit` detects Foxit PDF Editor and Foxit PDF Reader so `trustprune apps` can report the install. PDF signature trust in Foxit is separate from the OS TLS store. trustprune prints where that trust comes from and how to change it in the app. It does not list, back up, or prune Foxit.

`apps` shows `guide only` when an install is found, with the executable or `.app` bundle in PATH. JSON adds `"guide_only": true`. A machine with no install shows `not-found`. On Linux and other systems the row is `not-found`: a current Foxit build for Linux is **unverified**, and those systems are not probed.

#### Where trust comes from

Foxit keeps a local Trusted Certificates list. The [Windows Trusted Certificates page](https://www.foxit.com/resource-hub/user-guide/foxit-pdf-editor-for-windows/trusted-certificates/) says **Protect > Sign & Certify > Trusted Certificates** opens the Trust Certificates window, where a certificate can be added, exported, viewed, deleted, or given a trust level. Trust levels on the certificate viewer are "Use this certificate as a trusted root" and trusting it for validating signatures or certified documents.

The [Foxit Approved Trust List (FATL)](https://www.foxit.com/blog/how-to-automatically-trust-digital-ids-for-digital-signatures/) downloads into that same local list. **File > Preferences > Trust Manager**, group **Automatic Foxit Approved Trust List updates**, option **Load trusted certificates from Foxit server**. It is selected by default. Foxit downloads new or updated roots every 28 days, and when a signed PDF's certificate has never been checked or was last checked more than 28 days ago.

On Mac, the same preferences also download the European Union Trusted Lists (EUTL) into that list. The [Mac Protect PDF guide](https://help.foxit.com/manuals/pdf-editor/mac/en-us/2025.3.0/Protect_PDF_Files.html) puts this under **File > Preferences > Trust Manager** (or **Foxit PDF Editor > Preferences > Trust Manager**), groups **Automatic Foxit Approved Trust Lists (FATL) updates** and **Automatic European Union Trusted Lists (EUTL) updates**, option **Load trusted certificates from Foxit FATL / EUTL server**. That option is selected by default, on the same 28-day schedule.

On Windows, [Signature preferences](https://www.foxit.com/resource-hub/user-guide/foxit-pdf-editor-for-windows/signature/) include **Windows Integration**: whether to trust all root certificates in the Windows Certificate Store when validating signatures and certified documents. **File > Preferences > Signature**. With Windows Integration on, a root removed from the Windows store drops out of that path. The FATL copy in Trusted Certificates stays.

#### Remove a root and turn off FATL

1. Open Foxit PDF Editor or Foxit PDF Reader.
2. Choose **Protect > Sign & Certify > Trusted Certificates**.
3. Select the certificate and delete it, or clear its trust for signatures and certified documents.
4. Turn off the download that would add it back. **File > Preferences > Trust Manager**. On Windows, clear **Load trusted certificates from Foxit server**. On Mac, clear **Load trusted certificates from Foxit FATL / EUTL server** in both the FATL and EUTL groups.
5. On Windows, open **File > Preferences > Signature** and clear the Windows Integration options that trust Windows certificate store roots. Do this when the root should also stop being trusted through the Windows store.

An administrator can set the same FATL download from policy. The [Foxit PDF Editor Deployment and Configuration 2026.2](https://cdn01.foxitsoftware.com/pub/foxit/manual/phantom/en_us/pdf-editor-deployment-and-configuration-2026.2.pdf) guide calls the setting "Load trusted certificates from Foxit server", with **Disable**, **Enable & Ask before updating**, and **Enable & Install silently**. It is written under `HKEY_CURRENT_USER\Software\Policies\Foxit\PDFEditor` or `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Foxit\PDFEditor`. The value names are **unverified**.

#### On-disk store

The Trusted Certificates list's file path and format are **unverified**. The Windows user guide describes the Trust Certificates window, and the 2026.2 deployment guide describes the FATL policy, and neither gives a path. trustprune does not try to list or back up that list. `list`, `add`, `allowlist`, `backup`, `restore`, and `connect` with `--app foxit` print this guide and exit 1, including under `--dry-run`. When no Foxit install is found, `list` exits 1 with `ERROR: foxit: store not found: no Foxit PDF Editor or Reader installation` and `connect` exits 1 with `ERROR: problem getting certs for "foxit": foxit: store not found: no Foxit PDF Editor or Reader installation`, instead of the guide, and both print the guide otherwise.

#### Install detection

The first existing install wins. PATH in `apps` is that file or bundle.

Windows searches `%ProgramFiles%`, then `%ProgramFiles(x86)%`. When the variable is unset, those default to `C:\Program Files` and `C:\Program Files (x86)`. A hit is a regular file at:

| Product | Path under the Program Files root | Source |
|---------|-----------------------------------|--------|
| Foxit PDF Editor | `Foxit Software\Foxit PDF Editor\FoxitPDFEditor.exe` | The [2026.2 deployment guide](https://cdn01.foxitsoftware.com/pub/foxit/manual/phantom/en_us/pdf-editor-deployment-and-configuration-2026.2.pdf) uses `C:\Program Files\Foxit Software\Foxit PDF Editor` as the install folder. It does not name the executable. |
| Foxit PDF Reader | `Foxit Software\Foxit PDF Reader\FoxitPDFReader.exe` | Current product name. The default directory is **unverified**. |
| Foxit PhantomPDF | `Foxit Software\Foxit PhantomPDF\FoxitPhantomPDF.exe` | Older Editor name. The path is **unverified**. |
| Foxit Reader | `Foxit Software\Foxit Reader\FoxitReader.exe` | Older Reader name. The path is **unverified**. |

A product folder with no executable is not an install. Per-user install directories are **unverified** and are not probed.

macOS searches `/Applications`, then `~/Applications`. A hit is a bundle whose `Contents/Info.plist` is a regular file. PATH is the `.app` bundle. The names are `Foxit PDF Editor.app`, `Foxit PDF Reader.app`, `Foxit PhantomPDF.app`, and `Foxit Reader.app`, in that order inside each folder. The Mac user guide does not state an install path. These are the product names in the default application folders.

### NSS profile files

For Chrome (Linux), Firefox, poppler (pdfsig, and Papers when its effective backend is NSS), and okular, backups copy the matching profile set from the certdb directory:

| DB style | Files |
|----------|-------|
| Shared DB (`cert9.db`) | `cert9.db`, `key4.db`, `pkcs11.txt` |
| Legacy (`cert8.db`) | `cert8.db`, `key3.db`, `secmod.db` |

Each backup directory also contains a `source` file recording the resolved profile directory the files were copied from (symlinks are followed). That file is not part of the profile set and is not restored onto the live profile. Restore into a different directory than the recorded profile is refused before any write unless `--force`. A backup with no `source` file (from an older release, or a legacy single file) is refused the same way unless `--force`. Allowlist refuses when this directory has no backup of its own and the newest backup was recorded for a different directory, unless `--force`. The error tells you to run `trustprune backup` for this store. Latest-backup selection never treats `source` or a `*.source` sidecar as a backup.

NSS modifications use Mozilla `certutil`: Darwin probes `/usr/local/opt/nss/bin/certutil`; Linux probes `/usr/bin/certutil`; FreeBSD probes `/usr/local/bin/certutil`. If none of those paths is an executable, the search falls back to `PATH` on non-Windows systems. Windows is not probed, including via `PATH`, because the system `certutil.exe` is not the NSS tool, so list, add, and allowlist are not available for a Windows Firefox profile. Backup and restore still copy the profile files. The `-d` argument uses the `sql:` prefix when `cert9.db` is present (shared DB) and `dbm:` for legacy `cert8.db`-only profiles. After changes to a `cert8.db` profile, the tool may print a restart hint for that app. List also reads built-in roots from the `libnssckbi` module with `certutil -L -h all`. A nickname prefixed `Builtin Object Token:` is kept when that certificate is not already on the internal token with the same nickname or fingerprint. Allowlist distrusts a built-in-only root by adding it to the internal token (`certutil -A`) and setting trust to `p,p,p` (`certutil -M`).

## Backup parent directories

| OS | Parent directory |
|----|------------------|
| Linux / Windows / FreeBSD | `~/.trustprune/` (read-only fallback `~/.cert-manage/`) |
| Darwin | `~/Library/trustprune/` (read-only fallback `~/Library/cert-manage/`) |

Per-store subfolders include `linux/`, `darwin/`, `freebsd/`, `java/`, `chrome/`, `firefox/`, `okular/`, `poppler/`, `ssl/`, `openssl/`, `certifi/`, `acrobat/`.

## Chrome Root Store (macOS and Windows)

On macOS and Windows, Chrome checks public TLS certificates against the [Chrome Root Store](https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.md), not the operating system's store. `trustprune list --app chrome` lists those roots. `trustprune apps` shows the row as `list only`.

- **What is listed.** The 95 trust anchors of Chrome Root Store version 45, read from `net/data/ssl/chrome_root_store` at Chromium commit `03b9cad96af1bffa513852cb4274dc701c0ae263` (4 December 2026). Every certificate's SHA-256 is checked against `root_store.textproto` when the snapshot is built, and the two source files are checked against the git blob ids Chromium's Gitiles reports. `make chrome-root-store` fetches a newer snapshot.
- **It is a snapshot.** It is not read from an installed Chrome and does not need Chrome installed. Chrome updates its store on its own schedule, so a Chrome newer or older than version 45 can trust a different set.
- **What is not listed.** Certificates a user or administrator added to the macOS or Windows store (for example "Always Trust" entries or enterprise roots), which Chrome can also honor. The intermediates the store carries for intermediate elision. The per-root constraints in the store, such as a distrust for certificates issued after a Signed Certificate Timestamp date, which are not applied. This is not every certificate Chrome might trust on a given machine.
- **Read-only.** `add`, `allowlist`, `backup`, and `restore` exit 1 with an error that says the store is built into Chrome. They write nothing, and `--dry-run` does not plan a change. On macOS, run trustprune without `--app` to work on the platform store. The Windows platform store is list-only too (see [Windows](#platforms)), so on Windows there is nothing to change.
- **`connect --app chrome`** checks a site's chain against these roots.

Linux is unchanged: `--app chrome` uses the NSS database at `~/.pki/nssdb`.

## Future stores

Researched but not yet supported:

- Container images
- Thunderbird and Chromium browsers on NSS
- Node. See [Node.js trust stores](nodejs.md) for the options Node.js provides to use a pruned or alternate trust store.
- Registry CAs
- .NET
- Android device I/O. `--app android` is guide only today: see [Android](#android) and the [research note](research/android.md).
- Kubernetes
- iOS live system store and USB inventory (**unverified**). File and profile workflows are in [iOS](#ios).
- PDF reader document-signing trust other than pdfsig's NSS DB (`--app poppler`), Okular (`--app okular`), and the Acrobat address book backup plus read-only settings report ([Acrobat](#acrobat)): listing or pruning Acrobat address book entries, and poppler/Okular GPG backends (Papers on the NSS backend is covered by `--app poppler`; Evince has no signature validation). See the [research note](research/pdf-readers.md). Foxit install detection and the pruning guide are in [Foxit](#foxit)

Flags for each store are listed in [Usage](usage.md).

[← Home](index.md)
