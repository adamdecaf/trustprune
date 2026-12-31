# trustprune

[![CI](https://github.com/adamdecaf/trustprune/actions/workflows/ci.yml/badge.svg)](https://github.com/adamdecaf/trustprune/actions/workflows/ci.yml)

**Your machine trusts hundreds of Certificate Authorities by default. Most of them you have never heard of. One bad CA is enough to break HTTPS for everyone who trusts it.**

In October 2026, the private keys of eight [eMudhra](https://emudhra.com/en/post/certificate-security-incident) intermediate CAs were compromised. Six of them could issue TLS certificates for any website. [Apple blocked](https://support.apple.com/en-us/149555) those certificates in Safari and system frameworks starting 19 October 2026, and later blocked the emSign ECC Root CA - G3. Command-line tools that still read `/etc/ssl/cert.pem` (git, curl, python3, and others) kept trusting the compromised chains until users removed the roots by hand — and a subsequent macOS update can restore Apple's copy of that file. The pattern is old: DigiNotar, Symantec, WoSign, and many others. The CA system still ships with more trust than most people need, and removing it is still harder than it should be.

`trustprune` gives you a single CLI to **list**, **backup**, **allowlist** (distrust), **restore**, and **create** PEM bundles, Java truststores, or unsigned Apple configuration profiles from the CA trust stores on your platform and in apps such as Java, Chrome, and Firefox.

Trust should be earned, not defaulted.


## Backups

New backups are written under `~/.trustprune/` (or `~/Library/trustprune/` on Darwin). Existing backups under `~/.cert-manage/` or `~/Library/cert-manage/` are still discovered read-only for restore; nothing is moved, renamed, or deleted from the old tree. When both trees have entries, the newest basename wins (primary path preferred on ties). Prefer an explicit `restore --backup` path if you mix older NSS filename layouts.

## 30-second quickstart

```bash
# 1. See what you currently trust
trustprune list
trustprune list --count
trustprune list --app java
trustprune list --app java --store /path/to/cacerts          # skip JAVA_HOME search
trustprune list --app certifi --store /path/to/venv/.../cacert.pem

# 2. Always take a backup before changing trust
trustprune backup
trustprune backup --app java

# 3. Allowlist: keep only the CAs you want (requires a prior backup)
trustprune allowlist --file urls.yaml
trustprune allowlist --app java --file urls.yaml
trustprune allowlist --app java --store /path/to/cacerts --file allowlist.yaml

# 4. Roll back if something breaks
trustprune restore
trustprune restore --app java

# 5. Or write a PEM bundle, Java truststore, or unsigned Apple configuration profile and leave the store unchanged
trustprune create --file urls.yaml --out ca-bundle.pem
trustprune create --file urls.yaml --format jks --out trusted.jks
trustprune create --file urls.yaml --format mobileconfig --out roots.mobileconfig
```

Allowlist files are YAML or JSON. See [docs/allowlists.md](docs/allowlists.md) for fingerprints, country filters, and generating an allowlist from hostnames, platform presets, or browser history. Country filters match the certificate Subject C by default; `country-source: ccadb` matches the countries named in the root's CCADB Geographic Focus instead, and omitting the key (or `country-source: subject`) keeps the Subject C behavior.

A Mozilla included-root baseline (roots `certdata.txt` trusts for server authentication) is at [docs/downloads/allowlists/mozilla-included.yaml](docs/downloads/allowlists/mozilla-included.yaml). A data-driven web baseline (the subset of those roots that anchored TLS chains of popular sites) is at [docs/downloads/allowlists/web.yaml](docs/downloads/allowlists/web.yaml). A top-1-million baseline, the same kind of file generated from a complete Tranco top-1-million list instead of a sample, is at [docs/downloads/allowlists/top1m.yaml](docs/downloads/allowlists/top1m.yaml). `--file` accepts those https URLs or a local copy. Steps are under [Baseline allowlists](docs/allowlists.md#baseline-allowlists). The web baseline's header records whether it is a complete scan of its source list or only a sample.

Go programs can apply that allowlist without changing a store. `certpool.New` reads the system store and returns an `*x509.CertPool` of the certificates the allowlist keeps. `certpool.FromFile` applies the same filter to a PEM bundle on disk. See [Go library](docs/allowlists.md#go-library).

> **Safety first:** Prefer experimenting against temp or container stores when learning. Back up first, every time. See [Safety](#safety) and the [docs site](https://trustprune.com/).

## Features

| Command | What it does |
|---------|----------------|
| [list](docs/basics.md#list) | Show trusted certificates in a platform or app store (audit) |
| [backup](docs/basics.md#backup-and-restore) / [restore](docs/basics.md#backup-and-restore) | Capture and roll back CA trust |
| [allowlist](docs/allowlists.md#allowlisting) | Distrust certificates that are not on your allowlist |
| [create](docs/usage-list-create-chain.md#create) | Write a PEM bundle, Java truststore (`jks`, `pkcs12`), or unsigned Apple configuration profile (`mobileconfig`) of allowlisted certificates from a store (read-only) |
| [add](docs/basics.md#add) | Add certificates to a store |
| [connect](docs/basics.md#connect) | Probe a remote HTTPS host using a chosen store |
| [diff](docs/usage.md#diff) | Compare two certificate files. One certificate each prints differing fields. PEM bundles are compared by SHA-256 fingerprint |
| [chain](docs/usage-list-create-chain.md#chain) | Show the certificate chain for a file or URL (read-only) |
| [gen-allowlist](docs/allowlists.md#generating-allowlists) | Build an allowlist from hostnames, platform presets, browser history, or URL lists |
| [apps](docs/usage.md#apps) | List supported application stores with detection status and paths |
| [discover](docs/usage.md#discover) | Find CA bundles and truststores with recognized file names (such as `cacert.pem`, `cacerts`, `.jks`, `.p12`, `cert9.db`) under a path or offline root, up to 64 MiB each (read-only) |
| [version](docs/usage.md#version) | Print the version (`trustprune version`, `trustprune --version`, or `trustprune -V`) |

Every command exits 0 on success, 1 on a runtime error, and 2 on a usage error; `allowlist --check` and `create --check` exit 3 when changes are pending; `allowlist --verify-hosts` and `--verify-file` check hosts against the updated store after the change and exit 4 when a failed verification was rolled back; see [Exit codes](docs/usage.md#exit-codes) for the table, including `diff` and `chain` and a missing store.

Allowlisting also applies Chromium's certificate blocklist, a Mozilla `certdata.txt` blocklist (server-auth distrust and roots whose distrust-after date has passed), Mozilla OneCRL (issuer+serial and subject+SPKI pairs of revoked intermediates), Apple's published blocked-certificate list, the [CCADB Mozilla Removed CA Certificate Report](https://ccadb.my.salesforce-sites.com/mozilla/RemovedCACertificateReportCSVFormat) (except removals that are only expiry or a voluntary / CA-requested withdrawal), the [CCADB Microsoft Included CA Certificate Report](https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV) (roots whose Microsoft Status is Disabled), and a built-in denylist of known-distrusted roots and their public keys (DigiNotar, CNNIC, WoSign, StartCom, Symantec legacy roots, the compromised eMudhra G3 intermediates, DYMO Root CA (for localhost), and the Sennheiser HeadSetup roots), so those certificates are never kept. That behavior cannot be disabled today.

To add a distrust before the next release, `--blocklist-url <path|https URL> --blocklist-pubkey <key>` loads a minisign-signed blocklist data file whose entries are added to the compiled-in denylist and blocklists, for example `trustprune --blocklist-url blocklist.json --blocklist-pubkey minisign.pub allowlist --file roots.yaml --backup`. If the external blocklist cannot be loaded or verified, the command fails before changing anything. See [Updatable blocklist data](docs/usage.md#updatable-blocklist-data).

## Platform and application support

Honest status as of November 2026. Levels match what the code does today.

### Platforms

| Level | Platform | Notes |
|-------|----------|--------|
| **Supported** | Linux (Alpine, Debian, Ubuntu, Rocky, Fedora/RHEL, Arch) | System CA dir list, add, allowlist, backup, restore (see Safety) |
| **Partial** | Darwin / macOS | Keychain-backed list/add/allowlist/backup/restore; system roots are SIP-protected; backup records the login-keychain certificates and the admin trust settings (System.keychain "Never Trust" overrides), and restore re-applies them, which may need an admin login; restore honors `--backup` for login-keychain backups |
| **List-only** | Windows | `list` works (PowerShell export of machine stores); `add`, `backup`, `allowlist`, and `restore` exit 1 with an error until they are implemented |
| **Supported** | FreeBSD 13, 14, and 15 | System CA store through `certctl`: list, add, allowlist, backup, restore (see Safety). Live changes need root. CI runs unit/CLI tests and a read-only `list` plus a dry-run allowlist in a FreeBSD guest via `vmactions/freebsd-vm` |
| **Documented** | iOS | No live system store and no silent add or remove of preinstalled roots. `list --file` reads `.mobileconfig` certificate payloads, including signed CMS/PKCS#7 profiles (the signature is not verified). `create --format mobileconfig` writes an unsigned profile that adds allowlisted roots. On-device audit and guided distrust steps are in the [research note](docs/research/ios.md). |

### Applications

| Level | Application | Notes |
|-------|-------------|--------|
| **Supported** | Java (`cacerts`) | Paths differ by distro and JDK vendor; use `--app java`. Windows needs a usable `JAVA_HOME` / cacerts path. Missing `cacerts`, a directory in its place, or a wrong keystore password fails immediately. Keystore password defaults to `changeit`; set `TRUSTPRUNE_JAVA_STOREPASS` to override (custom values use `-storepass:env`, not argv, and are not logged; no CLI flag; no other passwords are guessed). `create --format jks` or `pkcs12` writes a new truststore with that password and does not modify `cacerts`. |
| **Partial** | Chrome | Linux uses NSS (`~/.pki/nssdb`); Darwin/Windows list a built-in snapshot of the Chrome Root Store (read-only). Linux NSS restore uses the same recorded-profile guard as Firefox (`--force` overrides a mismatch or a backup with no recorded profile). |
| **Partial** | Firefox | NSS profile `cert8.db` / `cert9.db`. Backups record the profile directory; restore into a different profile, or from a backup with no recorded profile, is refused unless `--force`. |
| **Partial** | pdfsig / poppler | NSS DB used by pdfsig (`--app poppler`). `--store <dir>` is `-nssdir` and skips discovery. Otherwise the directory is the newest Firefox profile whose name contains `default` and that has a regular non-empty `cert9.db` (cert8-only profiles are skipped) when `certutil -L -d sql:<dir>` succeeds, or when certutil cannot be found or run. A profile that fails to open falls back to `~/.pki/nssdb` and does not try `/etc/pki/nssdb`. With no cert9 profile, `/etc/pki/nssdb` is used when it has a regular non-empty `cert9.db` and the probe succeeds or certutil is unavailable; otherwise `~/.pki/nssdb`. `list` shows that path. `apps` marks poppler found only when the chosen directory contains `cert9.db`. Allowlist refuses a latest backup recorded for a different directory when this store has no backup of its own, unless `--force`. Built-in `libnssckbi` roots are listed. A root that exists only in that module is distrusted with a `p,p,p` override. |
| **Documented** | Evince / Papers | No `--app` of their own. Papers uses poppler's default NSS DB when the effective backend is NSS, so host `--app poppler` covers that case, including built-in `libnssckbi` roots. Confirm the database path for a sandboxed Papers install (for example Flatpak) before relying on pruning; it can use a different `XDG_CONFIG_HOME`. A GPG backend is report-only, like poppler's GPG backend. Evince does not validate signatures (`main` at `e822030`). Sources: [platforms](docs/platforms.md). |
| **Partial** | Okular | PDF signature store (`--app okular`). Reads `~/.config/okular-generator-popplerrc` (`$XDG_CONFIG_HOME` if set) `[Signatures]`. Effective backend is `SignatureBackend` if set, else `POPPLER_SIGNATURE_BACKEND`, else the compiled default (NSS). NSS: `UseDefaultCertDB=false` uses `DBCertificatePath`; otherwise the same lookup as `--app poppler`. `list` shows that DB path. GPG: report only, no changes. Flatpak and other sandbox config paths are **unverified**. |
| **Supported** | Python certifi | Mozilla CA bundle used by requests and friends (`--app certifi`). Discovery via `certifi.where()`, pip vendored certifi, site-packages fallbacks; `--store` overrides the bundle on list/backup/connect/restore/add/allowlist. Restore records the bundle path and refuses a cross-path restore unless `--force`. |
| **Supported** | OpenSSL | CA bundle PEM files and OpenSSL cert directories (`--app openssl`): list/add/allowlist/backup/restore. Path order: `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, LibreSSL when present (Homebrew `.../etc/libressl/cert.pem` and `certs`, then OpenBSD/Alpine `/etc/ssl/cert.pem`), distro/Homebrew OpenSSL defaults, then git `http.sslCAInfo`. LibreSSL wins when its Homebrew `openssl` exists (`/usr/local/opt/libressl/bin/openssl`, `/opt/homebrew/opt/libressl/bin/openssl`) or `openssl version` starts with `LibreSSL` (not Darwin `/usr/bin/openssl`). Cert directories then use `openssl certhash` instead of `c_rehash`. `--bundle <pem>` selects an explicit PEM file for list, add, allowlist, backup, restore, create, chain, and connect and skips that discovery. PEM backups record the bundle path; restore into a different PEM (discovery or `--bundle`) is refused unless `--force`. Discovery allowlist accepts a backup recorded for the discovered PEM or a legacy backup with no `source` (a source-less backup may belong to another PEM and does not show the live file is recoverable). Hashed cert directories are not selected by `--bundle`. Darwin `/etc/ssl/cert.pem` stays `--app ssl`. |
| **Supported (Darwin)** | `ssl` (`/etc/ssl/cert.pem`) | list/add/allowlist/backup/restore for the CLI PEM bundle Apple keychain blocks do not cover; list uses a cryptobyte fallback for negative-serial certs Go rejects; truly unparsable PEM blocks stay skipped (stderr warning) and add/allowlist keep them when rewriting; see [platforms](https://trustprune.com/platforms) |
| **Partial** | Adobe Acrobat / Reader (`--app acrobat`) | Finds the newest `addressbook.acrodata` on Windows (`%APPDATA%\Adobe\Acrobat\<ver>\Security`) and macOS (`~/Library/Application Support/Adobe/Acrobat/<ver>/Security`). `DC` is newer than a numbered folder (`2024`, then `11.0`, then `10.0`). `backup` and `restore` copy that file unchanged and refuse while Acrobat, AcroRd32, or AdobeReader is running. `list` prints a read-only report of the AATL download, the EUTL download, and Windows store trust (`iMSStoreTrusted`), or, when none of the searched stores (registry key, preferences plist, address book) is found, exits 1 with an `ERROR:` that names what was looked for. `add`, `allowlist`, and `connect` print a pruning guide. The file format is unverified. Listing address book entries read-only was not attempted. Linux is not probed. Registry and plist settings are read and never written. See [platforms](https://trustprune.com/platforms). |
| **Guide only** | Android (`--app android`) | No host store and no device I/O. `apps` always reports `guide only`. `list --app android --file <dir> --allowlist <path>` prints a disable report on a pulled cacerts directory. `add`, `allowlist`, `backup`, `restore`, `create`, and `connect` print Settings and adb steps and do not write. See [platforms](https://trustprune.com/platforms). |
| **Guide only** | Foxit PDF Reader / Editor (`--app foxit`) | Detects an install on Windows and macOS. `apps` reports `guide only` and the install path. `list`, `add`, `allowlist`, `backup`, `restore`, and `connect` print a pruning guide (Trusted Certificates, FATL/EUTL, Windows Integration) and do not read or write Foxit trust data. When no Foxit install is found, `list --app foxit` exits 1 with `ERROR: foxit: store not found: no Foxit PDF Editor or Reader installation` and `connect --app foxit` exits 1 with `ERROR: problem getting certs for "foxit": foxit: store not found: no Foxit PDF Editor or Reader installation`, instead of the guide, and both print the guide otherwise. The on-disk Trusted Certificates list is unverified. See [platforms](https://trustprune.com/platforms). |
| **Documented** | Node.js | Node.js compiles its default roots into the binary. See [Node.js trust stores](docs/nodejs.md) for ways to use a pruned or alternate store. |



`--root <dir>` operates on the Linux platform store (no `--app`, or `--app linux`), or with `--app openssl`, `--app certifi`, or `--app java` that app's store, inside an offline root filesystem directory instead of the host. `list`, `backup`, and `create` read the platform, openssl, certifi, or java store there. `add`, `allowlist`, and `restore` change the platform, openssl, or java store there: platform writes need the Debian/Ubuntu/Alpine layout (a p11-kit layout is refused), openssl writes need a PEM bundle rather than only a hashed cert directory, and certifi is read-only with `--root`. `discover` is read-only and walks the root, or a path inside the root, reporting paths inside the root. Java keystores (JKS or PKCS#12) are read and written in process. `--bundle` cannot be combined with `--root`, and neither can `--store`, except `--store` with `--app java` to name a keystore inside the root; `list` also refuses `--file` and `--url`, and `allowlist` also refuses `--verify-hosts` and `--verify-file`. Other commands refuse `--root` with exit 2. See [Offline roots](docs/backup-restore.md#offline-roots---root).

For image builds, see [Deploying trustprune](docs/deploy.md).

To distrust a CA, see [Which stores still trust a distrusted CA?](docs/check-trust-stores-after-ca-distrust.md), [Remove a root CA from Java cacerts](docs/java-cacerts-distrust-ca.md), and [Remove a root CA from Python certifi](docs/python-certifi-distrust-ca.md).

## Environment

| Variable | Meaning |
|----------|---------|
| `TRUSTPRUNE_JAVA_STOREPASS` | When set (non-empty after trim), used as the keystore password for every `keytool` call under `--app java` and for `create --format jks` or `pkcs12`. With `--root`, the same password (default `changeit`) opens the Java keystore inside the root, which is read and written in process without `keytool`. `discover` tries this password, then `changeit`, then an empty password to open PKCS#12 keystores. Custom values are passed via keytool `-storepass:env` (child env + sudo --preserve-env) so the secret is not on the process or sudo command line and is not logged; the default `changeit` still uses `-storepass changeit`. Requires keytool `-storepass:env` (JDK 6+); the `-storepass:env` and JDK 6+ notes apply only to `keytool` calls. Leading/trailing whitespace is stripped; whitespace-only falls back to `changeit`. Apart from `discover`, no other passwords are guessed; there is no CLI flag. Details: [usage](docs/usage.md#environment). |

## Safety

Certificate-store edits can break HTTPS for browsers, package managers, and language runtimes. Treat every change as privileged.

1. **Backup first.** Allowlisting without a prior backup fails on purpose. Run `trustprune backup` (and `--app …` when targeting an app) before any allowlist. `restore` (and `restore --dry-run`) with no backup for that store also refuses before any write and exits 1, for example `ERROR: no backup for openssl in ~/.trustprune/openssl; run: trustprune backup --app openssl`. Discovery-based OpenSSL restore (no `--bundle`) follows the discovered PEM: it uses a backup recorded for that file (a legacy backup with no `source` still matches) and refuses a backup recorded for a different bundle unless `--force`. Allowlist of a discovered PEM uses those same candidates, not merely the newest openssl backup. A legacy backup with no `source` may belong to another PEM and does not show the live file is recoverable. With `--bundle <pem>`, backup records that file, restore and allowlist errors name that PEM and suggest `trustprune backup --app openssl --bundle <pem>` (plus `--backup <dir> --force` when a latest backup is for a different PEM), and restore of a different path is refused unless `--force`.
2. **Prefer temp or container stores** when experimenting. Do not point destructive tests at real `/etc` or `/usr` CA paths.
3. **Preview with `--dry-run`.** `add`, `backup`, `restore`, and `allowlist` accept `--dry-run` to print the plan without writing to any store. `allowlist --dry-run` lists kept certificates in a sorted SUBJECT/SHA256 table and ends with `dry-run: N kept, M removed`; `, K unmatched` and `, P allowlisted but blocked (<source>=<n>, ...)` are added when they apply. `-v`/`--verbose` with `--dry-run` replaces the Kept table with one table of all certificates, with ACTION, SUBJECT, SHA256, and REASON columns; ACTION is `keep`, `remove`, or `distrust`, and REASON says why each removed certificate was removed. `--format json` writes a pretty-printed plan, or `{"count": N}` with `--count`. A completed allowlist ends with `N removed, M kept` and the same extra clauses. `--count` prints only that removed count. `-v`/`--verbose` is accepted on every command and before the subcommand (`trustprune -v list …`).
4. **Elevation on Linux/unix.** CA refresh and root-owned file copies escalate with `sudo` when present on `PATH`, otherwise `su root -c …`. Already-root processes run the command directly. Password prompts use the controlling TTY; non-interactive hosts need cached credentials or a root shell. For unattended runs, `--non-interactive` (or `TRUSTPRUNE_NONINTERACTIVE=1`) uses `sudo -n` and never prompts: if root is needed and unavailable, the command exits 1 at once with a one-line `ERROR:` naming the command and path. `--no-escalate` never runs `sudo` or `su`, for builds that already run as root or in rootless containers. See [Non-interactive mode](docs/usage.md#non-interactive-mode).
5. **No stray positionals.** Commands other than `connect`, `chain`, and `diff` accept only flags. `connect` accepts one URL (`--url` or one positional, not both). `chain` accepts one target (`--file`, `--url`, or one positional argument, not a positional together with either flag). A positional path that is an existing regular file is read like `--file`; any other positional is a host or URL, like `--url`, and still needs `--remote` to dial. `--url` implies `--remote`. `diff` accepts exactly two certificate paths. Any other positional argument is rejected with exit 2 before any write (`unexpected argument(s): …`). Flags after a positional are still parsed, so `trustprune add --file x.pem extra --dry-run` is still a usage error and does not write. A shell glob that expands to more than one file can produce those extra arguments and is rejected the same way.

Linux restore uses a temp-dir-then-swap so a failed restore leaves the live CA directory intact. Explicit backup paths use `--backup`. For java, certifi, and poppler, restore `--store` is the store to restore into, matching backup/list; a backup taken from a different path is refused unless `--force`. For openssl, `--bundle <pem>` is the live PEM for list, add, allowlist, backup, restore, create, chain, and connect; `--backup` is the backup source, and a backup recorded for a different PEM is refused unless `--force`. NSS backups copy `cert9.db` / `cert8.db` and related profile files and record the profile directory; restore into a different profile, or from a backup with no recorded profile, is refused unless `--force`. Allowlist refuses when this directory has no backup of its own and the newest backup was recorded for a different directory, unless `--force`. Darwin platform restore honors `--backup` for the login-keychain backup directory. Full detail: [Backup and restore](https://trustprune.com/backup-restore).

## Install

Download a binary from the [latest release](https://github.com/adamdecaf/trustprune/releases) (tag `v1.2.0`), or build from source (Go **1.27** required):

```bash
git clone https://github.com/adamdecaf/trustprune.git
cd trustprune
make build          # produces ./trustprune
# or cross-compile:
make dist           # linux / osx / windows binaries under bin/
```

You can also install with the Go toolchain:

```bash
go install github.com/adamdecaf/trustprune@latest
# or, for unreleased work:
# go install github.com/adamdecaf/trustprune@master
```

`go install github.com/adamdecaf/trustprune@latest` installs the latest tag (`v1.2.0`). `@master` tracks unreleased work. Either form installs a binary named `trustprune` (Go uses the last path element).

### Usage examples

```bash
# Platform store
trustprune list                          # table (default); formats: table, long, json, openssl, observatory
trustprune list -v                       # full fingerprint, serial, path, dates, Subject C, CCADB country and owner
trustprune list --country US             # only certificates whose Subject C or CCADB country is US
trustprune -v list                       # same; -v/--verbose is accepted on every command and before the subcommand
trustprune list --format long           # multi-line dump
trustprune list --format openssl
trustprune list --format json --out certs.json          # --out writes every list format and --count; stdout stays empty
trustprune list --format observatory --out report.yaml
trustprune list --ui web             # local checklist page (prints the URL if headless)
trustprune list --ui web --allowlist allowlist.json  # start from an allowlist file; download writes JSON

# Apps
trustprune list --app java
trustprune list --app chrome
trustprune list --app firefox
trustprune list --app poppler
trustprune list --app poppler --store /path/to/nssdb   # pdfsig -nssdir; list shows this path
trustprune list --app okular                           # shows the NSS DB path, or that the backend is GPG

# From a file, or a downloaded PEM or DER bundle (Mozilla certdata.txt also works; not a TLS site lookup).
# Apple configuration profiles (.mobileconfig), including signed CMS/PKCS#7 files, work with list --file too.
# list --url: a non-200 is an error that names the status; the chain hint is only for a 200 HTML body.
trustprune list --file example.crt
trustprune list --file roots.mobileconfig
trustprune list --url https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/ckfw/builtins/certdata.txt

# Add
trustprune add --file cert.pem
trustprune add --file cert.pem --app java
trustprune add --file cert.pem --app certifi --store /path/to/cacert.pem

# Allowlist, backup, restore
trustprune backup
trustprune allowlist --file urls.yaml
trustprune restore                 # latest backup
trustprune restore --backup <path>  # explicit backup path
trustprune restore --app java --store /path/to/cacerts   # java/certifi/poppler: store to restore into

# Generate an allowlist
trustprune gen-allowlist --out allowlist.yaml --hosts example.com,api.example.com
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets
trustprune gen-allowlist --out allowlist.yaml --presets linux
trustprune gen-allowlist --out allowlist.yaml --from firefox
trustprune gen-allowlist --out allowlist.yaml --from browsers
trustprune gen-allowlist --out allowlist.yaml --file urls.txt
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets --stats
# --stats prints connection and timing details to stderr. Omit it and that block is not printed.
# --out is required: without it, gen-allowlist prints "ERROR: required flag --out not set" and exits with status 2
# Apply the result with the existing allowlist command (optionally a PEM bundle):
#   trustprune allowlist --file allowlist.yaml
#   trustprune allowlist --file allowlist.yaml --app openssl --bundle /path/to/ca-bundle.pem
# Or write a PEM bundle, Java truststore, or unsigned Apple configuration profile and leave the store unchanged (--format pem is the default):
#   trustprune create --file allowlist.yaml --out ca-bundle.pem
#   trustprune create --file allowlist.yaml --format jks --out trusted.jks
#   trustprune create --file allowlist.yaml --format pkcs12 --out trusted.p12
#   trustprune create --file allowlist.yaml --format mobileconfig --out roots.mobileconfig
#   trustprune create --file allowlist.yaml --app certifi --store /path/to/cacert.pem --out kept.pem
#   trustprune create --file allowlist.yaml --app openssl --bundle /path/to/ca-bundle.pem --out kept.pem

# Verify connectivity after a change
trustprune connect google.com            # bare host; treated as https://google.com
# ok https://google.com tls1.3 root=<name> sha256=<16 hex> leaf-expires=<YYYY-MM-DD>
trustprune connect -v google.com         # chain table after the summary; on verification failure, the presented chain. Ignored with --format json
trustprune connect --format json google.com
trustprune connect --app java https://example.com
# ERROR: https://expired.badssl.com: certificate expired 2015-04-12

# Show a certificate chain (read-only). Default table matches connect -v (16-hex SHA256).
# A positional path that is an existing file is --file. Anything else is --url.
trustprune chain --file leaf.pem --app openssl --bundle /path/to/ca-bundle.pem
trustprune chain leaf.pem --app openssl --bundle /path/to/ca-bundle.pem
trustprune chain -v --file leaf.pem --app openssl --bundle /path/to/ca-bundle.pem  # full 64-hex SHA256
trustprune chain --file leaf.pem --untrusted   # include a private CA
trustprune chain --file leaf.pem --all         # untrusted, expired, not-yet-valid, and blocklisted
trustprune chain --url example.com             # TLS lookup when no local chain is found (30s timeout); --url implies --remote
trustprune chain example.com --remote          # same lookup; a positional URL still needs --remote

# Compare two certificates (PEM or DER). Exit 0 when identical, 1 when they differ.
# One certificate each prints differing fields. Identical output is "identical".
# A bundle prints "- <sha256> <subject>" (removed) and "+ <sha256> <subject>" (added),
# then "removed N added N unchanged N". Identical bundles print "identical".
# -v prints left: and right: paths on bundle text. JSON ignores -v.
trustprune diff old.pem new.pem
trustprune diff backup.pem live.pem
trustprune diff --format json old.pem new.der

trustprune version
trustprune --version
trustprune -V
# No subcommand prints usage and exits 2; an unknown --app (e.g. --app nope) exits 1 and lists the valid apps
```

More detail: [docs/basics.md](docs/basics.md), [docs/allowlists.md](docs/allowlists.md).

## Building and testing

Go **1.27** is required (`go.mod`).

```bash
make build          # vet + unit tests + binary
make test           # full suite (uses Docker when available)
make coverage-floor # pkg/store >= 40%, pkg/cmd >= 35% (also run in CI)
MOCKED=true make test   # skip Docker-backed tests
```

Backup/restore tests use **temp directories only** and refuse paths under `/etc` or `/usr`. Do not point destructive tests at a real system CA directory.

Cross-platform binaries: `make linux`, `make osx`, `make win`, or `make dist`. CI cross-compiles `linux`/`darwin`/`windows` (`amd64`/`arm64`), runs unit tests on Ubuntu/macOS/Windows (including arm64 runners) and FreeBSD (via `vmactions/freebsd-vm` under an empty HOME), and runs Alpine/Debian/Ubuntu/Rocky/Fedora/Arch plus Firefox/Chrome Docker distro suites.

## Contributing

Help with docs, bugfixes, tests, and new or deeper store support is welcome. One focused PR at a time works best. The release plan is in [ROADMAP.md](ROADMAP.md).

See [CONTRIBUTING.md](CONTRIBUTING.md) for the make gates, CI, and secret scan.

1. Fork and clone the repo.
2. Use Go 1.27; run `make build` and `make test` (or `MOCKED=true make test`) before opening a PR.
3. Prefer temp / container stores in tests — never point destructive tests at a real system CA directory.

This project follows the [Google Code of Conduct](https://opensource.google.com/conduct/).

## Why this matters

Research keeps showing that default trust stores are larger than most users need:

- [Analysis of the HTTPS Certificate Ecosystem](docs/papers/https-imc13.pdf) (2013) — more than **1,800 entities** able to issue certificates for any website; compromise of one intermediate would force ~26% of HTTPS sites to re-issue.
- [CAge — Taming Certificate Authorities by Inferring Restricted Scopes](docs/papers/cage-fc13.pdf) — simple inference rules cut attack surface nearly tenfold without blocking most CA activity.
- [You Won't Be Needing These Any More: On Removing Unused Certificates From Trust Stores](docs/papers/on-removing-unused-certs.pdf) — only about two-thirds of trusted roots were observed signing HTTPS certificates.

Incidents keep showing the same pattern: one bad or unwanted root is enough to break HTTPS for everyone who trusts it. Browsers and vendors react after the fact; a CLI that can **list**, **backup**, **allowlist**, and **restore** trust stores is how you take that control yourself. A non-exhaustive sample of cases that justify that tooling (not a complete history of CA failures):

- **[DigiNotar (2011)](https://www.mozilla.org/en-US/security/advisories/mfsa2011-34/):** After fraudulent certificates — including a `*.google.com` wildcard used in active MITM attacks — were issued from DigiNotar’s CA, Mozilla [removed the DigiNotar root](https://blog.mozilla.org/security/2011/09/02/diginotar-removal-follow-up/) from its products. Anyone still trusting that root in a local store remained exposed until they removed it.
- **[Lenovo Superfish (2015)](https://blog.mozilla.org/security/2015/02/27/getting-superfish-out-of-firefox/):** Preinstalled adware installed a shared root CA (with a recoverable private key) into Windows and Firefox trust stores, so anyone with that key could impersonate any HTTPS site on affected machines. Users had to find and remove a vendor-installed root that browsers had not shipped.
- **[Dell eDellRoot (2015)](https://www.kb.cert.org/vuls/id/870761):** Dell Foundation Services installed the `eDellRoot` certificate *and its private key* into the Windows Trusted Root store, enabling MITM and spoofing. Microsoft later marked it untrusted via CTL updates; operators still needed to remove the root and stop the component that reinstalled it.
- **[CNNIC / MCS intermediate (2015)](https://blog.mozilla.org/security/2015/03/23/revoking-trust-in-one-cnnic-intermediate-certificate/):** CNNIC issued an unconstrained intermediate that a customer loaded into an SSL-inspection firewall, which then minted certificates for domains it did not control. Mozilla pushed the intermediate into OneCRL; the episode showed how a single trusted intermediate can MITM any site.
- **[WoSign / StartCom (2016)](https://blog.mozilla.org/security/2016/10/24/distrusting-new-wosign-and-startcom-certificates/):** After backdated SHA-1 certificates, undisclosed ownership ties, and other failures, Mozilla and [Google](https://security.googleblog.com/2016/10/distrusting-wosign-and-startcom.html) stopped trusting new certificates from these CAs. Default trust had to be walked back in stages across every affected client store.
- **[Symantec legacy PKI (2017–2018)](https://security.googleblog.com/2017/09/chromes-plan-to-distrust-symantec.html):** Systemic mis-issuance and weak oversight led Chrome and Mozilla to phase out trust in Symantec’s legacy roots (Thawte, VeriSign, GeoTrust, RapidSSL, and related brands). Site operators had to re-issue; users depended on browser updates to stop trusting a long-defaulted hierarchy.
- **[Kazakhstan MITM root (2019)](https://blog.mozilla.org/security/2019/08/21/protecting-our-users-in-kazakhstan/):** ISPs directed users to install a government root so HTTPS could be intercepted. Mozilla and Google blocked that root even when users installed it manually — a reminder that “trusted because someone put it in my store” is not the same as trustworthy.
- **[TrustCor (2022)](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/oxX69KFvsm4):** After researchers documented close ties between TrustCor and a company that distributed a malware SDK, Mozilla set distrust-after dates on TrustCor’s roots and later removed them from NSS. No public TLS mis-issuance was required for browsers to decide the CA should not stay in default trust.
- **[e-Tugra (2023)](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/C-HrP1SEq1A):** Following a breach of non-CA systems, inadequate change control, and slow incident response, Mozilla removed e-Tugra’s roots from its store (Chrome did likewise). Another case where default inclusion outlasted confidence in the operator.
- **[Entrust (2024)](https://security.googleblog.com/2024/06/sustaining-digital-certificate-security.html):** After years of compliance failures and delayed remediations, Chrome stopped trusting new Entrust/AffirmTrust TLS certificates (SCT after 11 November 2024). Mozilla took parallel distrust action. Large, long-trusted CAs can still leave users waiting on vendor schedules unless they can audit and trim local stores themselves.

## Background: CA incidents

Incidents keep showing that "trusted by default" is not the same as "trustworthy." Beyond [eMudhra / Apple (October 2026)](https://support.apple.com/en-us/149555), a non-exhaustive historical sample:

- [DigiNotar](https://en.wikipedia.org/wiki/DigiNotar)
- [CNNIC](https://blog.mozilla.org/security/2015/03/23/revoking-trust-in-one-cnnic-intermediate-certificate/)
- [Symantec issues](https://wiki.mozilla.org/CA:Symantec_Issues)
- [WoSign / WoTrus](https://wiki.mozilla.org/CA:WoSign_Issues)
- [Trustico CEO emailing DigiCert ~23k private keys](https://groups.google.com/forum/#!topic/mozilla.dev.security.policy/wxX4Yv0E3Mk)
- StartCom ([StartEncrypt](https://www.computest.nl/blog/startencrypt-considered-harmful-today/)), GlobalSign cross-signing mistakes, vendor-installed roots (e.g. [DYMO](https://github.com/njh/dymo-root-ca-security-risk), [Savitech](https://www.kb.cert.org/vuls/id/446847))
- See Mozilla's [CA Incident Dashboard](https://wiki.mozilla.org/CA/Incident_Dashboard) and [dev-security-policy](https://groups.google.com/forum/#!forum/mozilla.dev.security.policy)

Vendors and browsers react after the fact. `trustprune` is for putting that control on your own machine before the next incident.

## Related projects

| Project | Description |
|---------|-------------|
| [drduh/macOS-Security-and-Privacy-Guide](https://github.com/drduh/macOS-Security-and-Privacy-Guide#certificate-authorities) | Community guide to hardening macOS, including a Certificate Authorities section. |
| [kirei/catt](https://github.com/kirei/catt) | Certification Authority Trust Tracker — scripts and data for which CAs root programs trust. |
| [mkcert.org](https://mkcert.org/) | API to build custom PEM trust stores from Mozilla’s root list (include or exclude by label). |
| [mozilla/tls-observatory](https://github.com/mozilla/tls-observatory) | Suite for scanning TLS configurations and inspecting X.509 certificates. |
| [MSylvia/CertTrustSetter](https://github.com/MSylvia/CertTrustSetter) | Tool for installing certificates and modifying trust settings on macOS. |
| [nabla-c0d3/trust_stores_observatory](https://github.com/nabla-c0d3/trust_stores_observatory) | Continuously monitors and records major platforms’ root certificate stores. |
| [ntkme/security-trust-settings-tools](https://github.com/ntkme/security-trust-settings-tools) | macOS Keychain trust-settings tools for blocking certificates by fingerprint. |
| [sebdeckers/tls-keygen](https://gitlab.com/sebdeckers/tls-keygen) | Generates a self-signed TLS certificate and adds it to the local trusted store. |

## Related reading

- [SSL and the Future of Authenticity](https://moxie.org/2011/04/11/ssl-and-the-future-of-authenticity.html)
- [Mozilla Certificate Policy](https://www.mozilla.org/en-US/about/governance/policies/security-group/certs/policy/)
- [Mozilla CA Incident Dashboard](https://wiki.mozilla.org/CA/Incident_Dashboard)
- [mozilla.dev.security.policy](https://groups.google.com/forum/#!forum/mozilla.dev.security.policy)
- [TLS Working Group](https://datatracker.ietf.org/wg/tls/charter/)
- Apple: [About the compromised eMudhra intermediate CAs](https://support.apple.com/en-us/149555)
- eMudhra: [Statement on certificate security incident](https://emudhra.com/en/post/certificate-security-incident)

## Disclaimer
Editing CA trust stores can break TLS for your system, browsers, package managers and other apps. It can lock you out of sites and services, and it can weaken your security if you remove, add or restore the wrong certificates. You use trustprune at your own risk. Run `backup` before every change, keep those backups somewhere safe, and test against a temporary or container store first.

trustprune is provided "AS IS", without warranties or conditions of any kind. To the fullest extent the law allows, the authors and contributors are not liable for any damage, data loss, outage or security issue that comes from using it. See [LICENSE](LICENSE) (GNU General Public License v3.0 (GPLv3), Sections 15 and 16) for the full terms.

trustprune is not affiliated with or endorsed by Apple, Google, Mozilla, Oracle or any CA.

## License

GNU General Public License v3.0 (GPLv3), SPDX identifier `GPL-3.0-only`. See [LICENSE](LICENSE).
