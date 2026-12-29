---
layout: default
title: Backup and restore
description: "Where trustprune writes backups and how restore swaps a CA directory or application store back into place."
nav_order: 6
redirect_from:
  - /backup-restore/
---

# Backup and restore
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

Certificate-store edits can break HTTPS for browsers, package managers, and language runtimes. Treat every change as privileged.

## Best practices

1. **Backup first.** Allowlisting without a prior backup fails on purpose. Run `trustprune backup` (and `--app …` when targeting an app) before any allowlist, or pass `allowlist --backup` to take one first when the store changed since the newest backup.
2. **Prefer temp or container stores** when experimenting. Do not point destructive tests at real `/etc` or `/usr` CA paths.
3. **Verify after changes** with `trustprune list` and `trustprune connect https://…`.
4. **Keep a known-good backup** until you confirm the machine still reaches the sites and tools you need.

Add `--dry-run` to `backup` or `restore` to see exactly which files would be written or copied, without touching the store.

## Where backups are stored

Parent directory (created as needed):

| OS | Path |
|----|------|
| Linux, Windows, FreeBSD | `~/.trustprune/` (legacy read-only fallback: `~/.cert-manage/`) |
| Darwin | `~/Library/trustprune/` (legacy read-only fallback: `~/Library/cert-manage/`) |

| Store | Layout under the parent |
|-------|-------------------------|
| Linux platform | `linux/trustprune-backup-<time>/` — mirror of the live CA **directory** (`/usr/share/ca-certificates`, Fedora/RHEL/Rocky `/etc/pki/ca-trust/source`, or Arch `/etc/ca-certificates/trust-source`) |
| Darwin platform | `darwin/trustprune-backup-<time>/login.keychain/<sha256>.crt` — PEM exports of login-keychain certs, plus `admin-trust-settings.plist` (admin trust settings export) or `admin-trust-settings.absent` (no admin trust settings) beside `login.keychain/` |
| FreeBSD platform | `freebsd/trustprune-backup-<time>/` — mirrors of trustprune's managed FreeBSD add and distrust directories only (see [Platforms](platforms.md#freebsd)) |
| Java | `java/cacerts-<unix-timestamp>.bck` plus a `.source` sidecar recording the keystore path |
| Chrome / Firefox / poppler / okular (NSS) | `chrome/trustprune-backup-<time>/`, `firefox/trustprune-backup-<time>/`, `poppler/trustprune-backup-<time>/`, or `okular/trustprune-backup-<time>/` — full profile file set plus a `source` file recording the profile directory (see below) |
| OpenSSL | `openssl/trustprune-backup-<time>/` — PEM bundle saved as `ca-bundle.pem` plus a `source` file recording the path, or a mirror of a hashed cert directory |
| Darwin `--app ssl` | `ssl/trustprune-backup-<time>/cert.pem` — copy of `/etc/ssl/cert.pem` |
| Python `--app certifi` | `certifi/trustprune-backup-<time>/cacert.pem` plus a `source` file recording the bundle path |
| Acrobat `--app acrobat` | `acrobat/trustprune-backup-<time>/addressbook.acrodata` plus a `source` file recording the live path. The bytes are copied unchanged |

`<time>` is the UTC time of the backup as `YYYYMMDDTHHMMSSZ`, for example `trustprune-backup-20261215T233005Z`. Every store that writes a backup directory creates it exclusively; within one second the suffix starts above the highest one already there (`-2`, `-3`, …), so a name is never reused even after `--keep` removed an earlier one, and two backups never share a directory. Java keeps its single-file `cacerts-<unix-timestamp>.bck` layout and skips a name while any file of an earlier backup by that name is left.

`GetLatestBackup` picks the newest entry in that store’s folder by the time in its name, then by the collision suffix (`-10` is newer than `-9`). Older backups named with a bare unix timestamp (and legacy `cert8.db-<ts>` and `<name>-<ts>.bck` names) are still read and restored. Files named `source` or ending in `.source` are source sidecars, and files ending in `.trustprune-backup.json` are manifests; neither is a backup, and restore never copies them into a live store. Manifests sit beside the backup in the store's backup folder, never inside the copied store data, so a store file that happens to be named `trustprune-backup.json` is backed up, previewed, and restored like any other file.

### Offline roots (`--root`)

`--root <dir>` operates on the Linux platform store (no `--app`, or `--app linux`), or with `--app openssl`, `--app certifi`, or `--app java` that app's store, inside an offline root filesystem directory such as an extracted image or chroot, instead of the host. Trust-store paths and their symlinks are resolved relative to that directory, and store access never falls back to the host. `--root` scopes only the trust store: file arguments on the command line are still host paths. These are `add --file`, a local `allowlist --file` or `create --file` (and their local `--signature` and `--pubkey` paths), `restore --backup`, and `create --out`. For example, `create --root /mnt/image --file allowlist.yaml --out /tmp/roots.pem` writes `/tmp/roots.pem` on the host, not inside `/mnt/image`. Any other `--app` is refused, and so are commands other than `list`, `backup`, `create`, `add`, `allowlist`, `restore`, and `discover` (exit 2).

- `list`, `backup`, and `create` read the platform (`--app linux`), openssl, certifi, or java store in the root. `create` never changes the store. It writes to `--out` or stdout and refuses an `--out` that would overwrite the store or its CA sources.
- `discover` is read-only. It walks the root, or the path inside the root given as its argument (default `/`), and reports paths inside the root.
- `add`, `allowlist`, and `restore` change the platform, openssl, or java store in the root. For the platform store they need the Debian/Ubuntu/Alpine layout; a p11-kit layout (Fedora/RHEL or Arch) is refused, although `list`, `backup`, and `create` can read it. For `--app openssl` they need a PEM bundle; a root with only the hashed cert directory `/etc/ssl/certs` is refused. `--app certifi` is read-only with `--root`, so `add`, `allowlist`, and `restore` refuse it.
- On a Debian/Ubuntu/Alpine-style root, the bundle is rebuilt from the certificates that `/etc/ca-certificates.conf` enables, plus `/usr/local/share/ca-certificates`. If that file is missing or enables no certificate while the bundle still holds certificates it does not select, `add` and `allowlist` (including `--dry-run` and `--check`) refuse with an error naming `/etc/ca-certificates.conf` and change nothing, instead of rebuilding the bundle without those certificates. `restore --root` (including `--dry-run`) also refuses, before changing anything, when the `/etc/ca-certificates.conf` it would leave in the root is missing or enables no certificate and the backup holds certificates under `/usr/share/ca-certificates`. A backup taken while the file listed the enabled certificates restores that file and rebuilds the bundle. To recover, put `/etc/ca-certificates.conf` back in the root (for example, reinstall `ca-certificates` there), then rerun the command.
- `--bundle` cannot be combined with `--root`, and neither can `--store`, except `--store` with `--app java` to name a keystore inside the root. `list --root` also refuses `--file` and `--url`, and `allowlist --root` also refuses `--verify-hosts` and `--verify-file`.

Java keystores in the root are JKS or PKCS#12 `cacerts` files, read and written in process without `keytool`, and the keystore keeps its format and password. The keystore is found at `/etc/ssl/certs/java/cacerts`, then `/usr/lib/jvm/*/lib/security/cacerts` and `/usr/lib/jvm/*/jre/lib/security/cacerts` (in name order). With `--app java`, `--store` names a keystore inside the root, either as a path inside the root (`/opt/jdk/lib/security/cacerts`) or as a host path under the root directory. The keystore password is `TRUSTPRUNE_JAVA_STOREPASS`, or `changeit` when that is unset, as for the host Java store. Host `JAVA_HOME` and host Java installations are not used.

Offline backups are kept apart from host backups, under `roots/<id>/<store>/trustprune-backup-<time>/` in the same parent directory, where `<id>` identifies the root directory by its path. Host restore and host retention never select them, and `--if-changed` and `--keep` for one root only consider that root's backups. `restore --root` restores from the newest offline backup of that root, or from `--backup <path>`. A Java backup in a root is the keystore file `cacerts` in that backup directory, unlike the host Java `.bck` files, plus a `source` file recording the keystore's path inside the root. Each Java keystore in a root has its own backup folder, `roots/<id>/java/<keystore>/`, named from the keystore's resolved path inside the root, so the backup check before `allowlist`, the default `restore`, `--if-changed`, and `--keep` only consider backups of that keystore. `restore --root --app java --backup <path>` refuses a backup recorded for a different keystore in the root unless `--force` is set. `--backup` selects only the backup source: to restore a keystore other than the discovered one, also pass `--app java --store <that keystore>`.

### Manifest and content hash

Each new backup gets a manifest beside it in the backup folder: `.<backup>.trustprune-backup.json` for a backup directory (for example `.trustprune-backup-20261216T053005Z.trustprune-backup.json`), and `<file>.trustprune-backup.json` next to a Java `.bck` file:

```json
{
  "manifest_version": 1,
  "tool_version": "1.1.0",
  "created": "2026-12-15T23:30:05Z",
  "store_type": "certifi",
  "store_path": "/path/to/venv/lib/python3.13/site-packages/certifi/cacert.pem",
  "content_hash": "v1:5f2c…",
  "cert_count": 146
}
```

`store_type` is the `--app` name, or the OS name (`linux`, `darwin`, `freebsd`) for the platform store. `store_path` is the store's canonical path (absolute, symlinks resolved).

`content_hash` is `v1:` plus a SHA-256 over the store type, the store path, and one `<sha256 fingerprint> <trust state>` line per certificate, sorted, with duplicates counted. The order certificates appear in, labels, and NSS nicknames do not affect it. The trust state is the NSS trust flags (`SSL,S/MIME,JAR`) for firefox, chrome, poppler, and okular, the trust setting (denied, trusted, or default) on macOS, and `trusted` for stores without per-certificate trust (PEM bundles, Java keystores), where distrust removes the certificate. The hash covers what the backup copies. On macOS each keychain is read on its own and named in the entry, so a certificate in two keychains is counted twice and moving one between keychains changes the hash, and a `security dump-trust-settings` failure (other than a domain having no settings) fails the hash. The Linux platform store hashes every file in the CA directory it mirrors: certificates under the p11-kit `blocklist` are `distrusted` and the rest `trusted`, and every file also adds an uncounted entry over its path relative to the directory and its full bytes (a symlink over its path and target), so a rename, a byte change, or swapping certificates between an enabled and a disabled path changes the hash. On Debian-style Linux stores, `allowlist` leaves a certificate symlink alone when its target is outside the CA directory and prints a note, because it rewrites files in place (following the link) and the backup copies only the link, so the target could not be restored. Symlinks to files inside the CA directory are still rewritten. A CA file with other hard links is replaced with a new file instead of rewritten in place, so its other links (possibly outside the CA directory) keep their contents. FreeBSD hashes the certificates certctl trusts, every untrusted entry (`distrusted`, whether or not the certificate is trusted anywhere), and each file in the two managed directories it copies, by directory name, relative path, and full bytes. So two stores with the same number of certificates only match when every fingerprint and trust state is the same, and the same certificates in a different store or path never match. Backups that fail to hash are still written, without a manifest, and a warning is printed with `-v` or `--if-changed`. The manifest is written to the backup this run created, and only when that saved copy hashes the same as the store did before the copy. For the Linux platform store, FreeBSD, certifi, ssl, OpenSSL, and Java, the saved copy itself is hashed, so the manifest describes the bytes that were saved, and a change that was copied and then reverted is caught. macOS and the NSS stores do not hash their copies; there the live store is hashed again after the copy instead. That second reading catches a change still present after the copy, but not a change that was copied and then reverted before it. If the store changed while it was being copied, the backup is kept without a manifest and a warning is printed. A manifest left at that place by an earlier backup of the same name is removed first, so a backup that fails this check has no manifest. If the saved copy cannot be hashed, it is treated the same way. The manifest is written through a new temp file and renamed into place. NSS stores also add an uncounted entry for each profile file the backup copies (the certificate, key, and module databases), by name and full bytes, so a change to the key database or module configuration alone changes the hash. `allowlist --backup` stops with an error, before changing the store, when the backup it just took does not match the store as it was before the copy.

### Repeated runs: `--if-changed`, `--keep`, `allowlist --backup`

- `backup --if-changed` skips the backup and exits 0 when the newest backup of this store has the same `content_hash`. Backups whose manifest or `source` record names another store (for example another Firefox profile), with nothing naming this store, are passed over. A newer backup without a manifest whose owner is unknown, one whose manifest and `source` record disagree, one whose `source` record cannot be read, or one with a different hash, means no match.
- `backup --keep N` removes all but the newest N backups of this store after the backup or skip. Only `trustprune-backup-*` directories and Java `.bck` files whose manifest names this store, and whose `source` record (when there is one) can be read and agrees, are removed. `--keep` prunes the folder where this run's backup was written; when the newest backup is in the read-only legacy `~/.cert-manage` tree, it prunes the matching folder of the primary tree instead. The backup folder's path is resolved through symlinks before it is compared with the store. A Java `.bck` file is removed before its `.source` and manifest sidecars. The cleanup first creates a `<name>.bck.trustprune-removing` marker exclusively, so only one run removes a given backup's sidecars, and a new Java backup never takes a name while any `.bck`, `.source`, manifest sidecar, or marker by that name is left; a cleanup therefore never removes a later backup's `.source`. A later `--keep` run removes sidecars an interrupted removal left behind, and finishes a removal whose marker is more than an hour old: it renames the marker to `<name>.bck.trustprune-recovering` and removes the sidecars, and a run that finds a `recovering` marker whose `.bck` is gone finishes that removal. Java cleanup, stale-marker recovery, name allocation, and `--keep` removal of a `.bck` take an exclusive lock on `.trustprune-java-cleanup.lock` in the Java backup folder, held until the operation finishes. Within one process, callers also take a per-folder mutex, so two goroutines never share the lock. The lock is released when the process exits, so a paused cleanup is never treated as crashed while it still runs, and a crashed one never blocks recovery. Before removing a scanned `.bck`, `--keep` checks under the lock that the path still names the same file, so a name reused by a later backup is left alone. The newest backup, anything without a manifest, other stores' backups, and anything else in the folder (including the legacy `~/.cert-manage` tree) are left alone. `--dry-run` lists what would be removed. A backup that a running `allowlist --verify-hosts` or `--verify-file` may roll back to is kept until that run finishes. A backup the run takes (or, with `--dry-run`, would take) counts as the newest of the N and is never removed, even if the clock went backward and its name sorts before an existing backup; the newest existing backup is then no longer protected. So the preview lists the same backups the real run removes. `N` below 1 is a usage error (exit 2). A directory backup being pruned is first moved out of use under a hidden `.removing-` name, and if deleting it fails, the error reports the leftover path so it can be removed manually.
- `allowlist --backup` takes a backup before changing the store unless the newest backup already matches, and always takes one when there is none. Plain `allowlist` keeps the prior-backup requirement.

Running `backup --if-changed` (or `allowlist --backup` with an allowlist that changes nothing) ten times on an unchanged store leaves one backup. This needs the store to hash. A store that cannot be hashed (Acrobat, whose address book bytes are copied unchanged, or a run where hashing fails) gets a new backup without a manifest every run, and `--keep` does not remove those. When an allowlist does remove certificates, the first `allowlist --backup` saves the store from before the change; the next run saves the pruned store once, and later runs skip.

### Older trustprune versions

Versions before this change do not recognize `trustprune-backup-*` names. After upgrading, an older binary's `restore` on FreeBSD ignores the new backups, and on Linux it may pick an older unix-timestamp backup instead of the newest one. Pass `restore --backup <dir>` to an older binary, or keep using the newer one.

## Restore or allowlist with no backup

When no backup exists for a store, `restore` refuses before any filesystem write (dry-run included), prints `ERROR: no backup for <store> in <dir>; run: trustprune backup` (app stores such as firefox, chrome, ssl, openssl, and certifi suggest `trustprune backup --app <name>`), and exits 1. There is no fallback to a system default state. For `restore --app openssl --bundle <pem>`, the error names that PEM and the suggested command includes `--bundle <pem>`. When a latest openssl backup was recorded for a different PEM, the error also mentions `--backup <dir> --force`.

`allowlist` does the same: with no backup for the target store it refuses before any filesystem write (dry-run included, so no plan is printed), prints the same `ERROR: no backup for <store> in <dir>; run: trustprune backup` message (or `trustprune backup --app <name>` for `--app` stores, including java, ssl, openssl, and certifi), and exits 1. With `--app openssl --bundle <pem>`, the hint names the bundle and suggests `trustprune backup --app openssl --bundle <pem>`.

That no-backup message applies to stores that implement backup. On macOS and Windows `--app chrome` is the read-only built-in Chrome Root Store, so `backup`, `restore`, and `allowlist` exit 1 with an error that says so, write no backup directory, and do not suggest running `backup`. On Windows, platform `restore` and `allowlist` exit 1 with an error that the operation is not implemented on the Windows platform store, including under `--dry-run`. `trustprune backup` cannot create a platform backup there either. See [Windows](#windows).

## Linux: temp-dir swap and rollback

`linuxStore.Restore` does **not** delete the live CA directory before copying. It:

1. Mirrors the backup into a sibling temp directory (`<ca.dir>.restore-tmp`).
2. Renames the live directory aside to `<ca.dir>.restore-old`. It always uses that fixed path, so an operator can find it even after a crash; restore prints the path only when a failure leaves `<ca.dir>.restore-old` in place.
3. Renames the temp directory into place as the live CA dir.
4. Runs `update-ca-certificates` / `update-ca-trust` (via `sudo` unless already root).
5. On refresh failure, moves the failed tree to `<ca.dir>.restore-failed` and renames the aside directory back.
6. On success, removes the aside directory. If that removal fails, restore still succeeds and prints a warning naming `<ca.dir>.restore-old` (remaining contents may be incomplete).

If the swap rename itself fails after the live tree was moved aside, the previous directory is renamed back. A failed mirror leaves the live directory untouched.

`Restore` honors an explicit backup path (`trustprune restore --backup …`). Empty `where` uses the latest backup under `~/.trustprune/linux/` or the legacy `~/.cert-manage/linux/`; the primary path wins for duplicate basenames. A path that is not a directory, or a directory with no files (source sidecars do not count), is refused before any write, dry-run included, so an empty or typo `--backup` cannot replace the live CA directory with an empty tree.

## NSS: full file set

NSS backups for Chrome (Linux), Firefox, poppler, and okular copy whichever members of the profile set exist:

| Style | Files |
|-------|-------|
| `cert9.db` present | `cert9.db`, `key4.db`, `pkcs11.txt` |
| else `cert8.db` | `cert8.db`, `key3.db`, `secmod.db` |

With no `--backup`, NSS restore uses the newest backup recorded for this profile, so a newer backup of another profile does not hide it. When this profile has no recorded backup, it uses the newest backup and refuses a source mismatch unless `--force` is given.

### Temp-dir swap and rollback

`nssStore.Restore` does **not** copy profile files straight onto the live paths. It:

1. Stages the backup set into a sibling temp directory (`<profile>.restore-tmp`).
2. Moves each existing live file aside under `<profile>.restore-old/`. It always uses that fixed path, so an operator can find it even after a crash; restore prints the path only when a failure leaves `<profile>.restore-old/` in place.
3. Renames each staged file into the live profile.
4. On any staging or swap failure, rolls live files back from the aside directory and removes the temp dirs.
5. On success, removes the temp and aside directories. If either cleanup fails, restore still succeeds and prints a warning naming the kept path (remaining contents may be incomplete), matching Linux restore behavior for `.restore-old`.

A failed stage leaves the live profile files untouched. Restore from a **legacy single file** uses the same stage-then-swap path onto `cert9.db` (or `cert8.db` if the backup basename contains `cert8`). Explicit `--backup` is honored. A backup whose profile files are missing, or that contains a zero-byte profile file (`cert9.db`, `key4.db`, and the rest of the set, or a legacy single file), is refused before any write, dry-run included, so an empty database cannot replace the live profile.

Backup also writes a `source` file in the timestamp directory recording the resolved profile directory the files came from (symlinks are followed so a later retarget cannot silently match). That file is not part of the profile set and is not copied onto the live profile. Restore compares it to the profile being restored into and refuses a different directory before any write (dry-run included) unless `--force` is given. A backup with no `source` file — an older release, or a legacy single file — is refused the same way unless `--force`. Firefox profiles share one backup directory, so a source-less backup is not assumed to belong to the profile currently selected.

## Java

Backup copies the live `cacerts` file into `~/.trustprune/java/` (or `~/Library/trustprune/java/` on Darwin) and writes a `.source` sidecar recording the keystore path. Restore installs the chosen backup with the atomic stage-and-rename swap described below.

`--app java --store <cacerts>` overrides trust-store search on `list`, `backup`, `connect`, `restore`, `add`, and `allowlist` (the keystore to operate on, not the backup). Use `--backup <path>` to restore a specific `.bck` file. Restore into a different path than the backup recorded is refused before any write unless `--force` is given. Latest-backup selection prefers the newest `.bck` whose recorded source matches the target keystore. Restore stages into `<cacerts>.restore-tmp` and renames over the live keystore (the same atomic install as OpenSSL PEM, certifi, Darwin `--app ssl`, and Acrobat), and refuses to start if a previous run left `<cacerts>.restore-old`. If `cacerts` is a symlink, the write updates the target file and leaves the symlink in place.

## Darwin notes

- System root keychain is SIP-protected and is not rewritten.
- Backup exports certificates from the **login** keychain under `darwin/trustprune-backup-<time>/login.keychain/<sha256>.crt`. It also records the admin trust settings, which hold the device-wide overrides such as the “Never Trust” settings `allowlist` writes for `/Library/Keychains/System.keychain`, next to `login.keychain/`: `admin-trust-settings.plist` is the output of `security trust-settings-export -d`, kept byte for byte, or the empty marker `admin-trust-settings.absent` is written when the admin domain has no trust settings. Any other export failure fails the backup. The backup is written to a hidden staging directory and published under its timestamp name only after every step succeeds. Per-user trust settings are not exported separately; the login keychain certificates are.
- For a timestamp backup, restore refuses a `login.keychain` that is a symlink. Restore checks the `login.keychain` folder before and after reading its certificate exports and refuses the backup if that folder was replaced or removed during that read; it does not check this child folder again later. Restore also refuses the backup if the backup directory itself is replaced or removed before preflight finishes reading the admin trust settings record. A `login.keychain` path given directly may be a symlink; restore then checks only its parent, the directory that holds the admin trust settings record. Keep the whole backup directory unchanged from the start of preflight through the end of restore, including when restoring from a directly given `login.keychain` path.
- Restore checks the login keychain exports and the admin trust settings record before changing anything, and fails before any change when the record is invalid: both files present, or an `admin-trust-settings.plist` that is empty, unreadable, or not a property list.
  - With `admin-trust-settings.plist`, restore replaces the admin trust settings with the recorded export (`sudo security trust-settings-import -d <plist>`). Importing needs root or admin authentication.
  - With `admin-trust-settings.absent`, the admin domain had no trust settings when the backup was taken, so restore clears the admin trust settings by importing an empty trust settings record.
  - With neither file, the backup was written before admin trust settings were recorded. Restore keeps its earlier behavior for it: it clears “Never Trust” overrides for Apple system roots where applicable.
- If importing the admin trust settings is denied, for example because the user lacks administrator rights or cancels the authorization prompt, restore still re-adds the missing login-keychain certificates from the same backup. It then exits with status 1 and reports that only those login-keychain certificates were restored and that the admin trust settings were NOT restored, along with the command to retry the same backup as the same user with administrator authorization. If the login-keychain restore also fails, the error reports both failures. Other admin import failures stop before restoring login-keychain certificates.
- Restore then re-adds missing login-keychain certs from the chosen backup. Empty `where` uses the latest backup; `--backup` may be the timestamp directory or the `login.keychain` directory itself. With no backup, restore fails before writing anything, including under `--dry-run`.
- `restore --dry-run` prints the admin trust settings step (import the recorded export, clear the settings, or the earlier behavior for a backup with no record) and the login keychain step, and writes and imports nothing.

## Darwin `--app ssl` (`/etc/ssl/cert.pem`)

Backup copies the live PEM into `~/Library/trustprune/ssl/trustprune-backup-<time>/cert.pem`. Backup directories use exclusive `Mkdir` and add a `-2`, `-3`, … suffix on a same-second collision so two backups never share a directory.

Restore and other writers install via a sibling temp directory:

1. Stage into `<dst>.restore-tmp` (a directory next to the live file).
2. **Copy** the live PEM aside to `<dst>.restore-old` (never move it), so the live path stays readable during the swap.
3. Rename the staged file over `dst`.
4. If `<dst>.restore-old` already exists before a restore, refuse with an error naming that path (do not delete it).
5. After a successful swap, a failed aside cleanup warns on stderr naming the kept path and still returns success.

Explicit `--backup` is honored (PEM file or backup directory containing `cert.pem`).


## Python certifi (`--app certifi`)

Backup copies the live certifi CA bundle into `~/.trustprune/certifi/trustprune-backup-<time>/cacert.pem` (or `~/Library/trustprune/certifi/...` on Darwin) and writes a `source` file in that directory recording the bundle path. Backup directories use exclusive `Mkdir` and add a `-2`, `-3`, … suffix on a same-second collision.

Restore and other writers use the same atomic sibling-temp install as `--app ssl` (stage into `.restore-tmp`, copy the live file aside to `.restore-old`, rename over the destination; refuse a leftover `.restore-old`). An empty allowlist result is refused. Restore with no backup returns an error before any filesystem write (dry-run included). Restore into a different path than the backup recorded is refused before any write unless `--force` is given. Latest-backup selection prefers the newest directory whose recorded source matches the target bundle.

Path discovery matches `docs/usage.md`: `--store` overrides the bundle on `list`, `backup`, `connect`, `restore`, `add`, and `allowlist`. Then Python `certifi.where()`, pip's vendored certifi, then site-packages fallbacks. On `add` and `allowlist`, `--file` stays the certificate or allowlist file. For restore, `--backup` selects the backup source.

## OpenSSL (`--app openssl`)

Manages curl/git/OpenSSL and LibreSSL CA bundles and cert directories. Path resolution (first existing wins): `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, LibreSSL locations when LibreSSL is present (Homebrew `.../etc/libressl/cert.pem` then `.../etc/libressl/certs` under `/usr/local` and `/opt/homebrew`, then OpenBSD/Alpine `/etc/ssl/cert.pem`), distro/Homebrew OpenSSL defaults, then `git config --get http.sslCAInfo`. LibreSSL is present when a Homebrew `libressl` `openssl` binary exists or `openssl version` starts with `LibreSSL`. Darwin `/usr/bin/openssl` does not count. Darwin `/etc/ssl/cert.pem` is never chosen as the openssl default; that file is `--app ssl`.

- **PEM file** (for example `/etc/ssl/certs/ca-certificates.crt`): backup copies into `openssl/trustprune-backup-<time>/ca-bundle.pem` and writes a `source` file recording the bundle path. Restore and other writers use the same atomic sibling-temp install as `--app ssl`. An empty allowlist result is refused.
- **Cert directory** (for example Homebrew `/usr/local/etc/openssl/certs` or LibreSSL `.../etc/libressl/certs`): backup mirrors the directory. Restore stages into `<dir>.restore-tmp`, moves the live dir aside to `<dir>.restore-old`, then swaps. A backup with no `*.pem`/`*.crt` files, or with a zero-byte certificate file, is refused before any write, dry-run included. Remove deletes cert files that do not match the allowlist, then rehashes. LibreSSL runs `<openssl> certhash <dir>`. Otherwise `c_rehash` runs when that binary is available. `--bundle` does not select a directory.

Restore with no backup refuses before any filesystem write (dry-run included). Explicit `--backup` is honored and still names the backup source.

`--bundle <pem>` on `list`, `backup`, `restore`, and `allowlist` uses that PEM and skips `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, distro defaults, and git. On `allowlist`, `--file` remains the allowlist. On `restore`, `--backup` remains the backup source. With `--bundle` and no `--backup`, restore picks the newest backup whose `source` matches that PEM (backups with no `source` file are skipped). If none matches, the error names the bundle and suggests `trustprune backup --app openssl --bundle <pem>`; when a latest backup was recorded for a different PEM it also mentions `--backup <dir> --force`. A backup recorded for a different path (an explicit `--backup`) is refused before any write unless `--force`. Backups with no `source` file can still be applied with an explicit `--backup`. Discovery restore (no `--bundle`) of a PEM uses the newest backup recorded for that file and also accepts a legacy backup with no `source`; a backup recorded for a different bundle is refused unless `--force`. Allowlist uses the same selection. Automatic restore of a discovered cert directory ignores PEM backups that record a `source` and uses the newest remaining backup (directory mirrors have no `source` file), passing over mirrors whose manifest names a different certificate directory. Restore into a cert directory refuses a PEM bundle backup (one that has a `source` file), including an explicit `--backup`. If discovery cannot resolve a path, only backups with no `source` file match.

## Acrobat (`--app acrobat`)

Backup copies the newest per-user `addressbook.acrodata` into `~/.trustprune/acrobat/trustprune-backup-<time>/addressbook.acrodata` (or `~/Library/trustprune/acrobat/...` on Darwin) and writes a `source` file in that directory recording the live path. The file is opaque: the copy is byte for byte, with no certificate parse. Backup directories use exclusive `Mkdir` and add a `-2`, `-3`, … suffix on a same-second collision.

Restore writes that copy back with the same atomic sibling-temp install as `--app ssl` (stage into `.restore-tmp`, copy the live file aside to `.restore-old`, rename over the destination; refuse a leftover `.restore-old`). A backup recorded for a different path is refused before any write unless `--force`. A zero-byte `addressbook.acrodata` backup is refused before any write, dry-run included, so an empty file cannot replace the live address book. Restore with no backup returns an error before any filesystem write (dry-run included). The live address book has to exist; a missing file is `addressbook.acrodata not found`.

Backup and restore refuse while a process image named Acrobat, AcroRd32, or AdobeReader is running. They do not create a backup directory in that case. `--dry-run` prints the copy plan and does not write, and it still refuses when one of those processes is running.

`list` prints a read-only report of the AATL, EUTL, and Windows store trust settings and does not parse the file. When none of the searched stores (registry key, preferences plist, address book) is found it exits 1 with `ERROR: acrobat: store not found: no Acrobat or Reader registry key, preferences plist, or address book`, like any other missing app store, and prints nothing on stdout, including with `--format json`. Listing address book entries read-only was not attempted. The file is treated as opaque.

`allowlist` does not edit the file. With no backup it returns the usual no-backup error. With a backup it prints the pruning guide. See [Platforms](platforms.md#acrobat).

## Okular (`--app okular`)

When the effective signature backend is NSS, backups are the same NSS profile set as poppler, under `okular/trustprune-backup-<time>/`, with a `source` file recording the directory. Restore and allowlist use that recorded path the same way as firefox and poppler.

When the backend is GPG, `backup`, `restore`, and `allowlist` report the GPG backend and exit 1. They do not create a backup directory.

## Foxit (`--app foxit`)

Foxit is guide only. `backup`, `restore`, and `allowlist` print the pruning guide and exit 1. They do not create a backup directory. The Trusted Certificates file is **unverified**, so there is nothing to copy. See [Platforms](platforms.md#foxit).

## Windows

On Windows, platform `add`, `backup`, `allowlist`, and `restore` are not implemented. They exit 1 with an error, including under `--dry-run`. Only `list` reads the machine certificate stores. Backup and restore are tracked in [#556](https://github.com/adamdecaf/trustprune/issues/556), and add and allowlist in [#557](https://github.com/adamdecaf/trustprune/issues/557).

The flags of `backup` and `restore` are listed under [backup](usage.md#backup) and [restore](usage.md#restore) in Usage.

[← Home](index.md)
