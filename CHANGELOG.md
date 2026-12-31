# Changelog

## Unreleased

### Fixed

- `allowlist --app java` deletes certificates directly, without `sudo`, when the current user can write the keystore. Keystores the user cannot write still use `sudo`, and errors from those elevated commands now say that `keytool` ran with sudo.
- `add --app openssl` (including `--root`) and `add --app certifi` refuse a non-empty target that is not a PEM certificate bundle, in both the real run and `--dry-run`, and preserve existing `TRUSTED CERTIFICATE` blocks when adding. (#746)
- Certificate names with only an organizational unit no longer start with `, `. Filtering a PEM bundle no longer counts preserved `TRUSTED CERTIFICATE` blocks as skipped certificates. (#748)

### Behavior changes scripts may rely on

- `allowlist --verify-hosts` and `--verify-file` wait for verification before printing the result. After a rollback, stdout reports no removals and the restored certificates, `--count` prints `0`, and JSON includes `"rolled_back": true`. A failed rollback is also reported on stdout. Previously stdout reported the reverted changes as completed removals.
- YAML and JSON allowlists with an unknown key fail with an error naming the file and the key, before any write or backup. Previously unknown keys were ignored. YAML allowlists now also match fingerprints under the older `Fingerprints` key, as JSON allowlists already did; a YAML file containing both `Fingerprints` and `fingerprints` is an error.
- Commands given `--blocklist-url` now fail with exit code 1 before running or writing anything if the external blocklist cannot be read, fetched, verified, or parsed. Previously they warned and continued with the compiled-in blocklist data. `--blocklist-url` without `--blocklist-pubkey`, or an empty `--blocklist-url`, is a usage error (exit 2). Without `--blocklist-url`, the compiled-in blocklist data is still used.

### Documentation

- New [Node.js trust stores](docs/nodejs.md) page compares the ways to make Node.js use a pruned or alternate trust store. (#743)
- New [Deploying trustprune](docs/deploy.md) page shows how to prune a trust store while building an image: a Debian or Ubuntu Dockerfile, a multi-stage build that copies a bundle from `create` into a minimal final image, an extracted root filesystem with `--root`, and a Packer shell provisioner. It notes that image builds should run as root or with `--no-escalate`, that backups written inside a container stay in that image layer, and that `allowlist --check` exit 3 fails a `RUN` step or a default Packer shell provisioner. (#741)
- New [How to check root certificates on iPhone](docs/research/ios.md) guide. (#751)
- New [Linux guide](docs/_posts/2026-12-02-how-to-distrust-a-root-ca-on-linux-debian-ubuntu-rhel-arch.md) shows how to distrust one root CA on Ubuntu, Debian, RHEL, and Arch. (#752)
- New [guide to checking trust stores after a CA distrust](docs/check-trust-stores-after-ca-distrust.md) covers which system and application stores still contain a CA. (#753)
- New [Java cacerts guide](docs/java-cacerts-distrust-ca.md) shows how to remove a root CA or create a separate Java trust store. (#754)
- New [Python certifi guide](docs/python-certifi-distrust-ca.md) shows how to remove a root CA or create a separate PEM bundle. (#755)
- Split [Usage](docs/usage.md) into child pages for [allowlist](docs/usage-allowlist.md), [gen-allowlist](docs/usage-gen-allowlist.md), and [list, create, and chain](docs/usage-list-create-chain.md), with redirects from the old anchors. (#756, #757, #758)

## 1.2.0 - 2026-12-30

### Behavior changes scripts may rely on

- Successful `backup`, `restore`, and `allowlist` runs print less by default: `backup` prints only the backup path, `restore` prints nothing, and `allowlist` prints only its summary. Scripts that matched the `... completed successfully` sentences should pass `-v` or match the new output. (#629)
- `backup --if-changed`, `backup --keep`, and `allowlist --backup` print only the backup path by default; their status sentences are printed only with `-v`. (#686, #714)
- A missing certifi, openssl, ssl, or java store fails with `<app>: store not found: ...`. Scripts that matched the old `bundle not found at`, `store not found at`, `has no cacerts`, or `openssl bundle ... not found` text should match `store not found` instead.
- `list --app acrobat` exits 1 when Acrobat is not installed, instead of printing `acrobat: not installed` and exiting 0.
- A bare `trustprune` with no command exits 2, not 0.
- `--app java` reports a wrong keystore password or a non-keystore file as one clean `ERROR: java keystore <path>: ...` line, without raw keytool text unless `DEBUG=1`. (#710)
- The project license is now GPL-3.0-only, previously Apache-2.0. (#669, #670)
- New backups are directories named `trustprune-backup-YYYYMMDDTHHMMSSZ` (UTC, with `-2`, `-3`, ... on a same-second collision) instead of a bare unix timestamp, and each has a hidden manifest beside it (`.<backup>.trustprune-backup.json`). Scripts that find backups by a numeric directory name should match `trustprune-backup-*` as well. Older unix-timestamp backups are still read and restored. Older trustprune binaries do not recognize the new names: their FreeBSD restore ignores them, and their Linux restore may pick an older unix-timestamp backup. (#648)

### Added

- macOS backups now record the admin trust settings, which hold the device-wide overrides such as the System.keychain "Never Trust" settings, next to the login keychain exports: `admin-trust-settings.plist` is the admin trust settings export, or the empty marker `admin-trust-settings.absent` is written when there are none. Restore imports a recorded export with `sudo security trust-settings-import -d`, or clears the admin trust settings for a backup that recorded none; both need an admin login. Backups with neither file keep the previous restore behavior. Restore reads the login keychain exports and the admin trust settings record once, before changing anything, and refuses a timestamp backup whose directory changes during preflight, whose `login.keychain` folder changes while restore reads its certificate exports, or whose `login.keychain` is a symlink. A `login.keychain` path given directly may be a symlink, and for it restore checks only the parent directory that holds the admin trust record. Keep the whole backup directory unchanged from the start of preflight through the end of restore. `restore --dry-run` prints the admin trust settings step and changes nothing. See [Darwin notes](docs/backup-restore.md#darwin-notes). (#699, #701, #703, #704)

- New `discover` command finds CA bundles and truststores under a path by recognized file name, for files up to 64 MiB: vendored PEM bundles (`cacert.pem`, `ca-bundle.crt`, `ca-certificates.crt`, `cert.pem`), Java `cacerts` and other JKS or PKCS#12 truststores, and NSS `cert9.db` and `cert8.db`. Each store is printed once with its path, owning app or runtime, kind, and certificate count, as a table or with `--format json`. Symlinked and hard-linked aliases are folded into one row. The command is read-only and supports `--root`, where paths are reported inside the offline root. Closes #639.
- `list --country <XX>` shows only certificates from one country (ISO 3166-1 alpha-2, any case). A certificate is kept when XX is its Subject C or one of the countries named in its CCADB Geographic Focus. When nothing matches, `list` prints an empty listing and exits 0. A value that is not two ASCII letters is a usage error (exit 2).
- Allowlists accept `country-source: ccadb` to match `countries` against the countries named in the root's CCADB Geographic Focus instead of the certificate Subject C. The default, `subject`, is also used when the key is omitted or empty, so existing allowlists behave as before. Any other value is an error. Part of #640.
- `--root <dir>` operates on an offline root filesystem directory, such as an extracted image or chroot, instead of the host. It is a global flag, accepted before or after the subcommand, on `list`, `backup`, `create`, `add`, `allowlist`, `restore`, and `discover`; other commands refuse it with exit 2. It supports the Linux platform store (no `--app`, or `--app linux`), `--app openssl`, `--app certifi`, and `--app java`; any other `--app` is refused. `list`, `backup`, and `create` read all four. `add`, `allowlist`, and `restore` change the platform store, which needs the Debian/Ubuntu/Alpine layout (a p11-kit layout is refused), the openssl PEM bundle (a root with only a hashed cert directory is refused), or the Java `cacerts` keystore (JKS or PKCS#12, read and written in process); `--app certifi` is read-only with `--root`. `discover` is read-only and walks the root, or a path inside the root, reporting paths inside the root. `--bundle` cannot be combined with `--root`, and neither can `--store`, except `--store` with `--app java` to name a keystore inside the root, `list --root` also refuses `--file` and `--url`, and `allowlist --root` also refuses `--verify-hosts` and `--verify-file`. Offline backups are kept apart from host backups under `roots/<id>/<store>/`. See [Offline roots](docs/backup-restore.md#offline-roots---root).

- `--blocklist-url <path|https URL>` loads a minisign-signed blocklist data file that adds entries to the compiled-in denylist and blocklists, so a new distrust does not have to wait for a release. `--blocklist-signature` (default `<blocklist-url>.minisig`) and `--blocklist-pubkey` (required) give the detached signature and the minisign public key, the same key format as allowlist `--signature`/`--pubkey`. External entries only add to the compiled-in data. If the file cannot be read or fetched, the signature is missing or fails, no public key is given, or the file is malformed, trustprune prints a `WARNING:` and uses only the compiled-in data; unsigned or unverified data is never applied. `version -v` prints the active blocklist data date and source. With `--non-interactive`, a `WARNING:` is printed when the active blocklist data is older than `--blocklist-stale-days` days (default 90). See [Updatable blocklist data](docs/usage.md#updatable-blocklist-data) for the file format and the incident-response workflow. Part of #638.
- `list -v` adds `SUBJECT-C`, `COUNTRY`, and `OWNER` columns. `SUBJECT-C` is the certificate Subject C. `COUNTRY` and `OWNER` come from the CCADB included-roots report: the countries named in the Geographic Focus (ISO 3166-1 alpha-2, joined with commas) and the CA owner. They can differ from Subject C. `list --format tsv -v` adds the same columns. `list --format json` adds `subject_country`, `ccadb_owner`, `ccadb_geographic_focus`, and `ccadb_countries`.

- `allowlist --verify-hosts <hosts>` and `allowlist --verify-file <path>` check hosts over TLS with the updated store after `allowlist` writes. Both require `--backup`. If any host fails certificate verification, the failing hosts are listed, the store is restored from the backup `--backup` took or reused, and trustprune exits 4; if that restore fails it exits 1 and names the backup for manual recovery. Hosts that cannot be reached are warnings and do not roll back. `--dry-run` and `--check` print `would verify N hosts` and dial nothing. v1 supports the Linux platform store, `certifi`, `openssl`, `ssl`, `java`, and `freebsd`; other stores are a usage error (exit 2).

- Backups are idempotent. Each backup is a `trustprune-backup-YYYYMMDDTHHMMSSZ` directory (UTC, `-2`, `-3`, … on a same-second collision) with a manifest beside it (`.<backup>.trustprune-backup.json`, never inside the copied store data) holding a versioned content hash of the store's certificate fingerprints and trust state, bound to the store type and path; labels such as Java keystore aliases are not part of the hash. `backup --if-changed` skips (exit 0) when the newest backup of the same store matches, `backup --keep N` prunes older manifest-backed backups of that store only (with `--dry-run` support; N below 1 is exit 2), and `allowlist --backup` takes a backup first unless the newest one already matches. Older unix-timestamp backups are still read and restored and never match `--if-changed`. The manifest is written to the backup the run created, only if the store hashes the same after the copy. The hash covers what Backup copies (all of the Linux CA directory including the blocklist, FreeBSD untrusted entries and managed directories, macOS duplicates across keychains). `--if-changed` and `--keep` pass over other stores' backups by manifest and `source` record, and `--keep --dry-run` counts the backup the run would take. A store that cannot be hashed, such as Acrobat, gets an unmanifested backup on every run that `--keep` leaves alone. `allowlist --backup --check` reports pending changes through its exit code. Older trustprune binaries do not recognize `trustprune-backup-*` names or the hidden manifest files: their FreeBSD restore ignores them and their Linux restore may pick an older unix-timestamp backup.

- `allowlist --check` plans like `--dry-run`, changes nothing, needs no backup, and exits 3 when a real run would remove or untrust a trusted certificate (0 when nothing is pending). It honors `--format` and `--count` and wins over `--dry-run`. `create --check` (with `--format pem` and `--out`) compares the SHA-256 fingerprint set of the bundle it would write with the existing file and exits 3 when the file is missing or differs; other formats are a usage error. A missing or unreadable store still exits 1. The exit-code table names 3 as "changes pending" and reserves 4 for a failed rollback.

- `--non-interactive` (or `TRUSTPRUNE_NONINTERACTIVE=1`) makes privilege escalation use `sudo -n` and never read from a terminal, so unattended `allowlist`, `restore`, and `add` runs fail fast with exit 1 and a one-line `ERROR:` instead of waiting at a password prompt. `--no-escalate` never runs `sudo` or `su`. Closes #631.

- On Linux, `add` and `restore` take an exclusive lock on the directory that holds the CA directory, so concurrent runs do not interleave and a restore that swaps the CA directory cannot lose the lock. An `add` that fails with `--non-interactive`, `TRUSTPRUNE_NONINTERACTIVE=1`, or `--no-escalate`, removes the certificate files it wrote and restores the ones it replaced. Added certificates are written to a temporary file and renamed into place, so a failed write never leaves a partial certificate. See #631.

- `make top1m-allowlist` is an explicitly invoked target that scans a complete Tranco top-1-million list into `docs/downloads/allowlists/top1m.yaml`, slowly and with a checkpoint so an interrupted run resumes with `RESUME=1`. It paces new names with `TOP1M_RATE` (default 10 per second), caps in-flight handshakes with `TOP1M_WORKERS` (default 32), refuses a list shorter than `TOP1M_N`, and writes the list ID, date window, names attempted and TLS handshakes completed into the header. The file is popular names only and still needs a prior backup. The completed scan is published as `docs/downloads/allowlists/top1m.yaml`. `make web-allowlist` also accepts `RATE=`. Neither target runs in default CI. Part of #536.

- `list --format tsv` writes the list table as tab-separated values on stdout: a header and one row per certificate, with single tabs between columns and no padding. It has the same columns as the default table, but SUBJECT, ISSUER, and SHA256-FINGERPRINT are printed in full. `-v` adds the verbose columns and always keeps the PATH column. In a field, a backslash is written as `\\`, a tab as `\t`, a newline as `\n`, and a carriage return as `\r`. `--count --format tsv` prints the plain count, and `list --help` and the unknown-format error list `tsv`.

- `list`, `chain`, and `connect` label a CA certificate that uses an ECDSA P-256 key as `p256-ca`. The label is based on the certificate's key type, not a name or a fixed inventory. A leaf (site) certificate with a P-256 key is not labeled. `list --format json` includes `labels` when any apply. `chain` and `connect` also show the label in their chain tables and JSON, including on a verified chain. Chrome plans to stop trusting these CA keys at 00:00 UTC on 15 March 2027. See [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/).

- `allowlist --strict` and `gen-allowlist --strict` drop CA certificates that use an ECDSA P-256 key, based on the certificate's key type, not a name or a fixed inventory. The default is off, so existing allowlist runs do not change until you opt in. A leaf (site) certificate with a P-256 key is not dropped for this reason. On `allowlist`, a named P-256 CA is reported as allowlisted but blocked (`p256-ca`). On `gen-allowlist`, each skipped CA prints a `NOTE:` and is omitted from the written file. This is ahead of Chrome's planned distrust of those CA keys at 00:00 UTC on 15 March 2027. See [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/).

- `allowlist --strict-keys` and `gen-allowlist --strict-keys` drop CA certificates that use an RSA-2048 key, based on the certificate's key type and modulus size, not a name or a fixed inventory. The default is off. A leaf (site) certificate with an RSA-2048 key is not dropped for this reason. On `allowlist`, a named RSA-2048 CA is reported as allowlisted but blocked (`rsa2048-ca`). On `gen-allowlist`, each skipped CA prints a `NOTE:` and is omitted from the written file. This is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. The announced 15 March 2027 change is only for ECDSA P-256 CA keys.

- `allowlist` and `gen-allowlist` accept `--drop-p256-ca` and `--drop-rsa2048-ca` as clearer names for the P-256 and RSA-2048 CA key policies. `--strict` and `--strict-keys` remain as aliases, so existing scripts keep working.

### Fixed

- `backup --if-changed` and `backup --keep` now print only the backup path by default, like a plain `backup`. When `--if-changed` skips, the path is the newest backup, which already holds the store. The `Backup skipped, <store> store unchanged since <path>` and `Removed old backup <path>` sentences are printed only with `-v`. `--dry-run` output is unchanged. Fixes #686.

- `apps --help` describes `--format` as `default: short, options: json, short`, matching the values `apps` accepts. It previously said `default: terse, options: json`, but `short` works and `terse` is rejected with exit 2. Fixes #685.

- `list -v` caps the `OWNER` column at 40 characters, with a mid-ellipsis when cut, instead of padding it to the longest CCADB owner (about 100 characters) and pushing `LABELS` far to the right on every row. `list --format tsv -v` and `list --format json` keep the full owner. Fixes #684.

- `add`, `allowlist`, and `restore` with `--root` no longer rebuild the bundle of a Debian/Ubuntu/Alpine-style root without the certificates that a missing or empty `/etc/ca-certificates.conf` does not select. When that file is missing or enables no certificate while the bundle still holds certificates it does not select, `add` and `allowlist` (including `--dry-run` and `--check`) refuse with an error naming `/etc/ca-certificates.conf` and leave the root unchanged. `restore --root` refuses the same way, before changing anything, when the configuration it would leave is missing or enables no certificate and the backup holds certificates under `/usr/share/ca-certificates`, instead of exiting 0 with an empty bundle. Closes #683.

- On success, `backup` prints only the backup path, `restore` prints nothing, and `allowlist` prints only its summary line (`N removed, M kept`, ...). The `Backup completed successfully: <path>`, `Restore completed successfully: <path>`, and `Allowlist completed successfully` sentences are printed only with `-v`. `--dry-run` plans and error output are unchanged. (#629)

- `trustprune help <command>` and `trustprune h <command>` print that command's help and exit 0, instead of failing with `unknown command`. Failures writing `--out` name the path the user gave (`cannot write <path>: ...`) instead of an internal staging file, and an `--out` that is an existing directory is rejected. `backup --dry-run` shows the resolved backup directory instead of a literal `$HOME/.trustprune/...`. `list` of an empty store reports `ERROR: no certificates in <store path>`, matching `list --file`, while `--count` still prints `0`. Unknown `apps --format` and `list --ui` values are usage errors (exit 2) that list the valid values. (#666)

- When `--app java` writes a keystore under `--root`, alias comparisons follow Java-style lowercasing for Greek final sigma followed by combining marks, and encoding fails if a retained entry's certificate was replaced in place instead of silently writing the old certificate. (#674)

- `list --allowlist` without `--ui web` or `--app android` fails with `ERROR: --allowlist requires --ui web or --app android`, instead of saying `--allowlist` is only used with `--ui web`. The exit status stays 2. (#713)

- When `keytool` prints a warning on stderr, such as `Warning: use -cacerts option to access cacerts keystore`, the real `keytool error: ...` on stdout is kept alongside the warning instead of being hidden by it. (7915797)

- `allowlist` and `restore` for `--app java` find the full alias of each keystore entry. JDK `cacerts` aliases such as `c_de,o_atos,cn_atos_trustedroot_root_ca_ecc_tls_2021 [jdk]` contain commas, and the alias was previously cut at the first comma, so removing an entry failed with `keytool error: java.lang.Exception: Alias <c_de> does not exist` and the store was left unchanged.

### Changed

- `discover` now lists a `.p12` or `.pfx` file that it cannot open with `TRUSTPRUNE_JAVA_STOREPASS`, `changeit`, or an empty password with an unknown (`?`) count, unless the file's unencrypted contents show a private key or no trusted certificate. Before, such a file was listed only when it was named `cacerts`. A listed file is a candidate truststore, not a confirmed one: its encrypted contents cannot be classified without the password, so a client bundle whose private key is encrypted can be listed this way. Fixes #708.

- `--app java` now reports a wrong keystore password, or a file that is not a JKS or PKCS#12 keystore, as one clean `ERROR:` line, such as `ERROR: java keystore <path>: wrong password; set TRUSTPRUNE_JAVA_STOREPASS to the keystore password` or `ERROR: java keystore <path>: not a JKS or PKCS#12 keystore`. The message no longer includes the `store/java:` wrapper or raw keytool text, and the PKCS#12 password and non-keystore errors, which previously had no `ERROR:` prefix, now have one. The raw keytool output is still printed with `DEBUG=1`. The same messages are used with `--root`. Fixes #710.

- `allowlist --backup` now prints only the new backup path on stderr by default, like a plain `backup`, and prints nothing when it reuses an existing backup. Warnings are still printed, such as `WARNING: can't hash the acrobat store, taking a backup:`, which appears before the new backup path for a store that cannot be hashed. The `Backup written to <path>` and `Backup up to date, <store> store unchanged since <path>` sentences are printed only with `-v`. Fixes #714.

- The project license changed from the Apache License 2.0 to the GNU General Public License v3.0 only (`GPL-3.0-only`). `LICENSE` now holds the GPLv3 text, and source file headers, code-generator templates, `README.md`, and the documentation name GPLv3. (#669, #670)

- When `gen-allowlist --from` finds no browser history URLs, the error now says what was checked. If no History file exists, the `unable to find <browser> History file` error (and the Firefox `places.sqlite` and Safari `History.db` errors) lists the paths searched. If History files were read but no URL is left, `no urls found to generate allowlist from` and `--from browsers`' `no browser history found` name the History files read, any found but unreadable, and how many URLs the 90-day cutoff dropped (including entries with no recorded visit). Closes #567.

- NSS (`firefox`, `poppler`, `okular`, Linux `chrome`) and macOS `allowlist` no longer count a certificate that is already distrusted (NSS flags `p,p,p`; a macOS Never Trust setting for SSL on the same certificate in the admin or system trust settings) as removed. `--dry-run` and `--count` report only the work a real run would do, so a second run reports 0.

- `gen-allowlist` prints one `skip <host>: <reason>` line on stderr for every host it cannot read, instead of a `NOTE:` for an untrusted certificate and a `WARNING: Unable to get certificates` for other failures. A name that does not resolve now prints that line too, without `DEBUG=1`, so a typo or a stale history host is visible. After the scan a `skipped N hosts: does not resolve 2, unreachable 1, ...` line gives the counts by reason, and the "unable to find any CAs" error ends with the same counts. A skipped host still adds no root, and `--stats` keeps its `failed by reason:` line.

- A missing okular or poppler NSS database now fails in the shared missing-store form, `<app>: store not found: no NSS database at <path>`, and the error wraps `store.ErrStoreNotFound`. The hint `run Firefox once or create one with certutil -N -d sql:<path>` is added only with `-v`. `list --app foxit` and `connect --app foxit` report `foxit: store not found: no Foxit PDF Editor or Reader installation` when no Foxit install is found, instead of printing the Foxit pruning guide, and print the guide otherwise.

- `list --ui web` has an Appearance button that cycles through system, light, and dark and names the selected mode, for example `Appearance: system`. Choosing system clears this port's saved choice in `localStorage` and saves `system` in the shared cookie, which every local port sees, so the page follows the system appearance again. A missing saved choice means system. The button used to switch only between light and dark, and once a choice was saved there was no way back to the system appearance.

- A missing certifi, openssl, ssl, or java store now fails in the same form as a missing Firefox, Chrome, or Acrobat store: `<app>: store not found: no <thing> at <path>`, for example `certifi: store not found: no CA bundle at /path/cacert.pem` or `java: store not found: no cacerts at JAVA_HOME=/path`. The error wraps `store.ErrStoreNotFound`, and the exit code is still 1. Setup hints that used to follow the path (`create or restore it before adding certificates`, `nothing to back up`, `nothing to allowlist`, `expected Darwin /etc/ssl/cert.pem`, which `cacerts` paths were tried) now print after a semicolon only with `-v`. Scripts that matched the old `bundle not found at`, `store not found at`, `has no cacerts`, or `openssl bundle ... not found` text should match `store not found` instead. A missing `--bundle` or `--store` file for openssl, a certifi or openssl store that cannot be found by discovery, and a java store that finds no installation use the same form as well. Every command sets `-v` for these errors, including `connect`.

- List LABELS and allowlist JSON `reason` (and verbose remove reasons) use space-free tokens (`p256-ca`, `rsa2048-ca`) and the same comma separator with no spaces, so the table and JSON match and are easy to split.

- `allowlist` lists, in the `allowlisted but blocked (...)` summary, only the sources that blocked at least one allowlisted certificate, each with a count (for example `(ccadb=30, rsa2048-ca=4)`). With `--format json`, `blocked_counts` has the same counts in both the dry-run plan and the real-run summary. In the dry-run JSON plan, a removed or blocked certificate has a `policies` array (`p256-ca`, `rsa2048-ca`) beside `blocklists` when an enabled key policy applies to it, instead of the policy appearing only in `reason`. `blocked_sources` is unchanged.

- The web-allowlist generator writes a checkpoint during a long scan and on SIGINT or SIGTERM, and can resume later with `-resume` (or `make web-allowlist RESUME=1`). A resumed run skips hosts already in the checkpoint and writes the same allowlist as an uninterrupted scan of the same list.

- The web-allowlist generator's check that `-checkpoint` and `-out` are not the same file now resolves path components in filesystem order, so an alias such as `link/../scan.checkpoint`, where `link` is a symlink to a subdirectory, is caught before the scan starts.
- `list --app acrobat` exits 1 when Acrobat is not installed (no registry key, preferences plist, or address book). It prints `ERROR: acrobat: store not found: no Acrobat or Reader registry key, preferences plist, or address book` on stderr and nothing on stdout, including with `--format json` or `--out`, like every other missing app store. It used to print `acrobat: not installed` and exit 0. Scripts that relied on exit 0 should handle the error.

- `allowlist` remove reasons (verbose `allowlist` remove lines and the JSON `reason`) no longer include `p256-ca` or `rsa2048-ca` when the matching key policy is off. A key-policy label appears in a reason only when `--drop-p256-ca` or `--drop-rsa2048-ca` (aliases `--strict` and `--strict-keys`) is set and the certificate is a CA with that key. Previously the reasons included the label for any removed RSA-2048 or P-256 CA, because they reused the `list` labels.

- `allowlist --dry-run -v` prints kept and removed certificates in one aligned table with ACTION, SUBJECT, SHA256, and REASON columns, sorted like `list`. Kept certificates have ACTION `keep`, and removed or distrusted certificates have `remove` or `distrust`, plus a note such as `from <path>` or `(alias …)` depending on the store. Previously removed certificates were free-text lines (`  remove <subject> (SHA256 <hex>) [reasons]`) after a separate Kept table. SUBJECT is capped at 40 characters, the same as the `list` table, with a mid-ellipsis when cut, in both the verbose table and the default Kept table.

- On macOS, if importing the admin trust settings during `restore` is denied, restore still re-adds the login-keychain certificates, then exits with status 1. If restoring the login-keychain certificates also fails, the error reports both failures. The error says that the admin trust settings were NOT restored and explains how to retry with administrator authorization. (#734)

- `backup --keep` now renames a directory backup to a hidden `.removing-` name before deleting it, so automatic backup selection ignores a partially deleted backup. `restore --backup` can still accept a leftover `.removing-` directory if it is named explicitly; do not restore from such a leftover. If the delete fails, the error names the leftover directory so it can be deleted manually. (#730, #732)

### Documentation

- `docs/usage.md` has an Exit codes section with one table for every command: 0 on success, 1 on a runtime error, 2 on a usage error, and the cases for a missing store, `diff` and `chain`. A CLI test runs every command against the table and compares the table with the docs, so they cannot drift. This is documentation and tests only; no exit status changed. The README no longer says a bare `trustprune` exits 0; it exits 2. Closes #634.

- The README now lists all three hosted baselines, including the top-1-million baseline `top1m.yaml`, and the roadmap records the full top-1-million web baseline as done.

- The web-allowlist generator records whether a file is a complete scan of its source list or only a sample, so a full top-1-million baseline will not keep the old "large sample" header. Progress lines include elapsed time, rate, and an ETA. `make web-allowlist` and the allowlists docs note that a million-name run is a long network scan.
- Recorded that trustprune does not ship a Censys or other internet-wide third-party observed-scan baseline. The hosted web.yaml file is already a site scan of observed roots. Rapid7 Project Sonar and Censys datasets are access-gated and do not allow bulk redistribution, and there is no compact public extract of Certificate Transparency roots that default CI can consume offline. The remaining usage-based baseline work is a full Tranco top-1-million scan.

- `list`, `chain`, and `connect` label a CA certificate that uses an RSA-2048 key as `rsa2048-ca`, the same way P-256 CAs are labeled `p256-ca`. A leaf (site) certificate with an RSA-2048 key is not labeled. `list --format json` includes the label in `labels` when it applies. Because the allowlist remove reasons come from the same labels, verbose `allowlist` remove lines and the JSON `reason` now also show `rsa2048-ca` for any removed RSA-2048 CA, even without `--strict-keys`.
- `list --format long` includes a `Labels` line when any list label applies, using the same tokens as the table `LABELS` column. The line is omitted when none apply.

## 1.1.0 - 2026-12-04

### Added

- On macOS and Windows, `list --app chrome` lists the Chrome Root Store: the 95 roots of version 45, from a snapshot of Chromium's `net/data/ssl/chrome_root_store` built into trustprune. Every certificate's SHA-256 is checked against the store's own list when the snapshot is generated. It does not include certificates added to the operating system's store, and it is not read from an installed Chrome. `connect --app chrome` checks a site against these roots. `apps` shows `chrome` as `list only` (`read_only` in JSON). `make chrome-root-store` fetches a newer snapshot. See [Platforms](docs/platforms.md#chrome-root-store-macos-and-windows).

- FreeBSD 13, 14, and 15: `list`, `add`, `allowlist`, `backup`, and `restore` work on the system CA store through `certctl`, replacing the stub that listed nothing and failed with "not implemented". `add` writes the certificate under `/usr/local/share/certs` and `allowlist` writes distrust files under `/usr/local/etc/ssl/blacklisted` (on 15, `.../share/certs/trusted` and `.../share/certs/untrusted`), then each runs `certctl rehash`, so base-system files are never touched. Live changes need root and print a `sudo trustprune` hint without it. Other releases exit 1 with a message that 13, 14, and 15 are supported. `--dry-run` prints the files and the `certctl rehash` step. Backups go to `~/.trustprune/freebsd/<timestamp>`.
- `list --ui web` has a Dark / Light button that saves the choice in the browser and follows the system appearance until then, without a flash of the other appearance on load.
- `gen-allowlist --from browsers` reads history from Brave, Edge, Arc, Vivaldi, Opera, Chromium, and Chrome Beta as well as Chrome, from every profile, on macOS, Linux, and Windows. Arc is read on macOS and Windows only, because it has no Linux build. Each can be selected on its own, for example `--from brave`. The `History` file is copied before it is read because the browser keeps it locked.

### Changed

- On macOS and Windows, `add`, `allowlist`, `backup`, and `restore` with `--app chrome` exit 1 and say the Chrome Root Store is read-only. They used to act on the operating system's store under the Chrome name, which is not where Chrome gets its public roots. On macOS, run them without `--app` to change the platform store. On Windows the platform store does not support them either.

### Fixed

- `backup --keep` no longer removes the backup that a running `allowlist --verify-hosts` or `--verify-file` may roll back to. The verification run protects that backup from before it changes the store until verification and any rollback finish, so a separate `backup --keep` of the same store cannot delete the recovery point while host checks are running. The protection ends when the run ends, including when it crashes. Retention holds the same lock while it deletes a backup, so a verification run cannot start protecting a backup that retention is deleting, and it refuses to protect a backup that is already gone.

- Automatic rollback after `allowlist --verify-hosts` or `--verify-file` no longer honors `--force`. For `certifi`, `openssl`, and `java`, if the store path now resolves to a different bundle or keystore than the one the backup was taken from (for example a symlink retargeted while hosts were checked), the rollback is refused, the other file is left unchanged, and trustprune exits 1 and names the backup for manual recovery. New `java` backups also record the resolved keystore beside the existing source record, because that record holds the path as given and does not change when a `cacerts` symlink is retargeted. A `java` backup from an earlier release has no resolved record, so its rollback is refused when the keystore path is reached through a symlink; explicit `restore` is unchanged.

- Follow-up hardening of the rollback protection: `backup --keep --dry-run` no longer creates rollback lock sidecars; `java` rollback installs to the resolved keystore it validated; a verification run refuses to pin a backup whose name was reused by another backup after retention deleted the snapshot; and a `java` backup refuses to record a resolved keystore if the path resolved elsewhere around the copy.

- `gen-allowlist --from safari` applies the 90-day window using the real visit times in `History.db`. It stamped every address with the current time before, so old history was never cut off. An address with no recorded visit is skipped.

- `list --ui web` shuts its local server down with a 5-second limit instead of waiting without one.

- `go test` checks that Go code and docs have no stub or "not implemented" message (Windows platform add, allowlist, backup, and restore are the intentional exception, tracked in #556 and #557) and that every TODO names an issue. Unfinished-work notes in the code were resolved or removed, and the permanently skipped placeholder tests were deleted.

- On macOS, `add` exits 1 with an error that names the certificate and includes the `security add-trusted-cert` output when that command fails, instead of reporting success. `--dry-run` still prints the plan and does not run `security`.

- `add` skips a certificate whose SHA-256 is already in an openssl or certifi PEM bundle, an `--app ssl` bundle, or an openssl cert directory, and prints `already present`. `--dry-run` says `already present` instead of `would add` for that certificate, and no second copy is written.

- Trailing-slash docs URLs such as `/usage/`, `/platforms/`, and `/basics/` redirect to the existing pages instead of returning 404. `/usage` and `/usage.html` are unchanged.

- `gen-allowlist --help` lists every supported `--from` source, including Chromium-family browsers such as `brave`, `edge`, and `chrome-beta`.

- `gen-allowlist --from` with an unknown source prints the valid sources and exits 2, and writes no allowlist. A typo next to a valid source is rejected the same way.

- `trustprune` with no command prints help on stderr and exits 2. `trustprune --help` and `-h` still print help on stdout and exit 0.

- `ERROR:`, `WARNING:`, and `NOTE:` lines go to stderr, including under a redirect such as `list --format json > certs.json`. Successful command output stays on stdout.

- On Windows, `add`, `allowlist`, `backup`, and `restore` exit 1 with an error that the operation is not implemented on the platform store, including under `--dry-run`. They no longer return success without doing any work.
- `gen-allowlist` no longer prints a bare `Unable to get certificates for <host>` for every host it cannot read. A host whose certificate does not verify (for example `gg.apple.com`, which presents a certificate from a private Apple root with no subject alternative names) prints a note that says why. A refused connection, a timeout, or a TLS error names the reason. A name that does not resolve prints nothing by default (one line under `DEBUG=1`), and `--stats` counts failures by reason.
- A browser store that is not installed no longer prints "This implementation is currently stubbed". `gen-allowlist --from browsers` skips it silently. `list`, `backup`, `restore`, `add`, and `allowlist` with `--app chrome` or `--app firefox` on a machine without that store exit 1 with an error that names the app and what was looked for.

## 1.0.0 - 2026-12-02

The features of this release match 0.2.0. 1.0 marks the CLI flags and output formats as stable going forward under semantic versioning. This release makes no new claims beyond that stability.

### Breaking

- The `cert-manage` name and alias were removed. Release archives no longer include `cert-manage-*` assets. Use `trustprune`.
- New backups are written under `~/.trustprune/` (or `~/Library/trustprune/` on Darwin). Existing backups under `~/.cert-manage/` or `~/Library/cert-manage/` are still discovered read-only for restore.
- The `whitelist` command was renamed to `allowlist`. `whitelist` is no longer a command.
- `apps --format json` uses snake_case `guide_only`. The previous key was `guideOnly`. Text output is still `guide only`.
- Default `list` output is a table. The old multi-line dump is `--format long`. `-v` / `--verbose` is verbose output (accepted on every command); the version is `trustprune version`, `trustprune --version`, or `-V`.
- `apps` lists application stores only. The platform store is `trustprune list` without `--app`.

### Added

- Commands: `allowlist`, `apps`, `create`, `chain`, `diff`, `connect`, `gen-allowlist`, and `version`.
- `--dry-run` on `add`, `backup`, `restore`, and `allowlist`. `allowlist --dry-run` prints a sorted kept table, counts for kept / removed / unmatched / allowlisted-but-blocked, and `--format json`.
- `--app openssl --bundle <pem>` on list, add, allowlist, backup, restore, create, chain, and connect. `--store` overrides java, certifi, and poppler paths.
- Stores and guides: certifi, poppler (and Papers when it uses that NSS DB), Darwin `/etc/ssl/cert.pem` (`--app ssl`), LibreSSL, a guide-only Android disable report, Foxit, Acrobat, and Okular.
- Allowlists as YAML or JSON (fingerprints, optional country filters), fetched from `https` with an optional SHA-256 pin and detached minisign signature. `gen-allowlist` can build one from hostnames, platform presets, browser history, or a Tranco list.
- Published baselines: Mozilla included roots, and a Tranco-derived web allowlist. Built-in blocklists cover Mozilla certdata distrust, OneCRL, Chromium, Apple, Microsoft CCADB, and known-bad roots (including the compromised eMudhra G3 intermediates). Allowlisted certificates that a blocklist still removes are reported rather than kept.
- `create` writes a PEM bundle, a Java truststore (`jks`, `pkcs12`), or an unsigned Apple configuration profile (`mobileconfig`) of allowlisted certificates without changing a store.
- `list --file` and `list --url` decode PEM, DER, Apple configuration profiles (unsigned XML or a signed CMS/PKCS#7 wrapper), Mozilla `certdata.txt`, and gzip (a `.gz` suffix or a gzip magic header), with a decompressed-size cap. `diff` uses the same decoder. Signed profiles that cannot be unwrapped report an `openssl smime` hint without parser internals. HTTP errors name the status and redact URL secrets.
- `chain` and `connect` for local files or remote hosts, with text or JSON output. `diff` compares one certificate or a bundle.
- A Go helper, `certpool`, that applies an allowlist to the system pool or a PEM file.
- `list --ui web`, a local checklist page that can export an allowlist.
- Safer restore and allowlist behavior: a backup is required before allowlist writes; empty backups are refused; Linux and Java restores stage then swap; NSS, openssl, and `--store` restores refuse a mismatched source unless `--force`.

### Changed

- Building from source requires Go 1.27.
- The CLI uses per-command `--flags` (urfave). Unexpected positional arguments are rejected before any write.
- JSON output uses snake_case keys and RFC 3339 UTC timestamps.

## 0.2.0 - 2026-12-02

First release under the **trustprune** name. The previous tag, `0.1.0` (2018-02-13, no `v` prefix), shipped the `cert-manage` CLI.

### Breaking

- The project, module, and primary CLI are now `trustprune` (`github.com/adamdecaf/trustprune`). The `cert-manage` command remains an alias through 0.2.x and prints a short rename notice on stderr when invoked under that name. Release archives still include `cert-manage-*` copies of the same binaries.
- New backups are written under `~/.trustprune/` (or `~/Library/trustprune/` on Darwin). Existing backups under `~/.cert-manage/` or `~/Library/cert-manage/` are still discovered read-only for restore.
- The `whitelist` command was renamed to `allowlist`. `whitelist` is no longer a command.
- `apps --format json` uses snake_case `guide_only`. The previous key was `guideOnly`. Text output is still `guide only`.
- Default `list` output is a table. The old multi-line dump is `--format long`. `-v` / `--verbose` is verbose output (accepted on every command); the version is `trustprune version`, `trustprune --version`, or `-V`.
- `apps` lists application stores only. The platform store is `trustprune list` without `--app`.

### Added

- Commands: `allowlist`, `apps`, `create`, `chain`, `diff`, `connect`, `gen-allowlist`, and `version`.
- `--dry-run` on `add`, `backup`, `restore`, and `allowlist`. `allowlist --dry-run` prints a sorted kept table, counts for kept / removed / unmatched / allowlisted-but-blocked, and `--format json`.
- `--app openssl --bundle <pem>` on list, add, allowlist, backup, restore, create, chain, and connect. `--store` overrides java, certifi, and poppler paths.
- Stores and guides: certifi, poppler (and Papers when it uses that NSS DB), Darwin `/etc/ssl/cert.pem` (`--app ssl`), LibreSSL, a guide-only Android disable report, Foxit, Acrobat, and Okular.
- Allowlists as YAML or JSON (fingerprints, optional country filters), fetched from `https` with an optional SHA-256 pin and detached minisign signature. `gen-allowlist` can build one from hostnames, platform presets, browser history, or a Tranco list.
- Published baselines: Mozilla included roots, and a Tranco-derived web allowlist. Built-in blocklists cover Mozilla certdata distrust, OneCRL, Chromium, Apple, Microsoft CCADB, and known-bad roots (including the compromised eMudhra G3 intermediates). Allowlisted certificates that a blocklist still removes are reported rather than kept.
- `create` writes a PEM bundle, a Java truststore (`jks`, `pkcs12`), or an unsigned Apple configuration profile (`mobileconfig`) of allowlisted certificates without changing a store.
- `list --file` and `list --url` decode PEM, DER, Apple configuration profiles (unsigned XML or a signed CMS/PKCS#7 wrapper), Mozilla `certdata.txt`, and gzip (a `.gz` suffix or a gzip magic header), with a decompressed-size cap. `diff` uses the same decoder. Signed profiles that cannot be unwrapped report an `openssl smime` hint without parser internals. HTTP errors name the status and redact URL secrets.
- `chain` and `connect` for local files or remote hosts, with text or JSON output. `diff` compares one certificate or a bundle.
- A Go helper, `certpool`, that applies an allowlist to the system pool or a PEM file.
- `list --ui web`, a local checklist page that can export an allowlist.
- Safer restore and allowlist behavior: a backup is required before allowlist writes; empty backups are refused; Linux and Java restores stage then swap; NSS, openssl, and `--store` restores refuse a mismatched source unless `--force`.

### Changed

- Building from source requires Go 1.27.
- The CLI uses per-command `--flags` (urfave). Unexpected positional arguments are rejected before any write.
- JSON output uses snake_case keys and RFC 3339 UTC timestamps.

## 0.1.0 - 2018-02-13

Last release of the project under the `cert-manage` name, tagged `0.1.0` (no `v` prefix).
