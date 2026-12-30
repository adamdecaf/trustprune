---
layout: default
title: Usage
description: "Command and flag reference for list, backup, allowlist, restore, create, connect, and application stores."
nav_order: 4
redirect_from:
  - /usage/
---

# Usage
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

Flags are per-command except `-v`/`--verbose`, `--non-interactive`, `--no-escalate`, `--root <dir>`, and the [blocklist data flags](#updatable-blocklist-data), which are accepted on every command and before the subcommand (`trustprune -v list …`). Root `-V` is an alias of `--version` (as is `-version`); `-v` is not a version alias. Only other flags a command actually uses are accepted (`trustprune apps --store x` is an unknown-flag usage error). `--root <dir>` works on `list`, `backup`, `create`, `add`, `allowlist`, `restore`, and `discover` against an offline root filesystem directory; other commands refuse it with exit 2. See [Offline roots](backup-restore.md#offline-roots---root). Add `--dry-run` to `add`, `backup`, `restore`, or `allowlist` to print the planned changes without writing to any store. `add`, `backup`, and `restore` list files and certificates. `allowlist --dry-run` lists kept certificates in a sorted SUBJECT/SHA256 table and ends with kept, removed, unmatched, and allowlisted-but-blocked counts; `-v` adds per-certificate remove and keep details and lists unmatched fingerprints. `--format json` writes a pretty-printed plan (or `{"count": N}` with `--count`). A real allowlist ends with `N removed, M kept`, plus `, K unmatched` when fingerprints in the file matched nothing, and `, P allowlisted but blocked (<source>=<n>, ...)` when the allowlist named certificates that a built-in denylist or blocklist still removed, or that `--drop-p256-ca` (alias `--strict`) dropped because they are CA certificates with an ECDSA P-256 key, or that `--drop-rsa2048-ca` (alias `--strict-keys`) dropped because they are CA certificates with an RSA-2048 key. `--count` prints only how many certificates were removed or untrusted. `create` reads a store, applies an allowlist, and writes a PEM bundle, a Java truststore, or an unsigned Apple configuration profile. It leaves the store unchanged and has no `--dry-run` flag. `chain` prints a certificate chain from a local file or a URL (`--file`, `--url`, or one positional argument). `--url` implies a TLS lookup; a positional URL still needs `--remote`. It is read-only and has no `--dry-run` flag. `-v` on `chain` prints the full SHA-256 in the text table.

Both `-flag` and `--flag` work. These docs use `--flag`.

Supported `--app` values: `acrobat`, `android`, `certifi`, `chrome`, `firefox`, `foxit`, `java`, `okular`, `openssl`, `poppler`, `ssl` (Darwin `/etc/ssl/cert.pem`). On macOS and Windows `chrome` lists the built-in Chrome Root Store snapshot and is read-only (`add`, `allowlist`, `backup`, and `restore` exit 1): see [Platforms](platforms.md#chrome-root-store-macos-and-windows). `acrobat` copies `addressbook.acrodata` on backup and restore. `list` prints a read-only AATL, EUTL, and Windows store trust report, or, when none of the searched stores (registry key, preferences plist, address book) is found, exits 1 with an `ERROR:` that names what was looked for. `add`, `allowlist`, and `connect` print a pruning guide: see [Acrobat](#acrobat) below and [Platforms](platforms.md#acrobat). `android` is guide only: see [Android](#android) below and [Platforms](platforms.md#android). `foxit` is guide only: see [Foxit](#foxit) below and [Platforms](platforms.md#foxit). `okular` uses NSS when that is the effective signature backend and reports GPG without changes: see [Okular](#okular---app-okular). The OS name (`linux`, `darwin`, `freebsd`, or `windows`) is accepted as `--app` and selects the platform store; `apps` lists application stores and does not show that name. `--store` with that name is rejected. An unknown `--app` value fails with exit 1 and an `ERROR:` that lists the valid apps, e.g. `ERROR: unknown app nope (apps: acrobat, android, certifi, chrome, firefox, foxit, java, okular, openssl, poppler, ssl)`.

Running `trustprune` with no subcommand prints the usage text on stderr and exits with status 2. `-h`, `--help`, `trustprune help`, `trustprune help <command>` (or `h <command>`), and `trustprune <command> -h` print help on stdout and exit 0. An unknown command after `help` is a usage error whose hint is `run 'trustprune --help' for usage`.

Usage errors (unknown flag, unknown command, stray positional args, missing required flag) exit 2. The message goes to stderr, starts with `ERROR:`, and the next line is a hint to run `--help` (that hint is not an `ERROR:` line). An unknown flag is echoed as typed: `-foo` is reported as `unknown flag -foo` and `--foo` as `unknown flag --foo`. Runtime errors go to stderr, exit 1, and keep the `ERROR:` prefix. `WARNING:` and `NOTE:` lines also go to stderr, so a redirect such as `list --format json > certs.json` is not polluted by a failure. `diff` also exits 1 when the certificates differ; that report is the command output and has no `ERROR:` prefix.

```text
ERROR: unknown flag --foo
run 'trustprune list --help' for usage
```

Unexpected positional arguments are rejected with exit status 2 before any write (`unexpected argument(s): …`). Flags after a positional argument are still parsed, so `trustprune add --file x.pem extra --dry-run` is still a usage error and does not write. A shell glob that expands into multiple files can produce those extra arguments and is rejected the same way. `connect` accepts one optional positional URL (or `--url`, not both). `chain` accepts one optional positional target (an existing regular file is `--file`; anything else is `--url`; not together with `--file` or `--url`). `diff` accepts exactly two certificate paths.


## Exit codes

Every command uses the same statuses: `0` for success, `1` for a runtime error, and `2` for a usage error. A runtime error goes to stderr as one `ERROR:` line. A usage error does the same and adds a hint to run `--help`. One more status is used for "changes pending": `3` from `allowlist --check` and `create --check`. `4` is used by `allowlist --verify-hosts` and `--verify-file` when verification failed and the store was rolled back. trustprune itself uses no other status.

| Command | Success | Usage error | Runtime error | Store not found | Notes |
|---------|---------|-------------|---------------|-----------------|-------|
| `add` | 0 | 2 | 1 | 1 | |
| `allowlist` | 0 | 2 | 1 | 1 | With no backup of the store it exits 1 before it looks further, unless `--backup` is passed, which takes a backup first on a real run (not with `--dry-run` or `--check`). With `--check` it needs no backup and exits 3 when changes are pending. With `--verify-hosts` or `--verify-file`, a failed verification that was rolled back exits 4 |
| `apps` | 0 | 2 | 1 | - | An unknown `--format` is a usage error (2), as for the other commands. A failed output write, such as `apps >/dev/full`, is a runtime error (1) |
| `backup` | 0 | 2 | 1 | 1 | |
| `chain` | 0 | 2 | 1 | 1 | Exits 1 when the chain is incomplete; that is not an `ERROR:` line |
| `connect` | 0 | 2 | 1 | 1 | Exits 1 when verification fails, including an unknown authority |
| `create` | 0 | 2 | 1 | 1 | With `--check` it exits 3 when the output file is missing or differs |
| `diff` | 0 | 2 | 1 | - | Exits 1 when the certificates differ; that is not an `ERROR:` line |
| `discover` | 0 | 2 | 1 | - | An unknown `--format`, more than one path, or an empty `--root` is a usage error (2). A missing or unreadable path or root, a starting directory that cannot be listed, a requested file that cannot be read, or a path that escapes `--root`, is a runtime error (1). Unreadable files and directories found during the walk are skipped. Finding no stores is success (0) |
| `gen-allowlist` | 0 | 2 | 1 | - | A host that cannot be read is skipped and does not fail a scan that collects at least one CA. If no CA is collected at all, for example `--no-presets --hosts 127.0.0.1:1`, that is a runtime error and it exits 1. With `--out` but no source, it prints help and exits 0 |
| `list` | 0 | 2 | 1 | 1 | |
| `restore` | 0 | 2 | 1 | 1 | |
| `version` | 0 | 2 | - | - | |

"Store not found" is a missing store, such as `--app certifi --store <missing path>` or an app that is not installed. It is a runtime error, so it exits 1 and the message starts with `<app>: store not found:`. A `-` means the case does not apply to that command.

`--non-interactive` (or `TRUSTPRUNE_NONINTERACTIVE=1`) and `--no-escalate` do not add a status. A privileged step that fails in either mode is a runtime error and exits 1. See [Non-interactive mode](#non-interactive-mode).

`trustprune` with no subcommand prints the usage text on stderr and exits 2. `-h`, `--help`, `help`, `<command> -h`, `version`, `--version`, and `-V` exit 0. A test runs every command against this table, so the table and the code cannot drift.

## apps

List every supported application store. For each store, show whether it was found on this machine and the store path. Detection is read-only. Running `apps` also refreshes a 24-hour cache under the user cache directory so `--help` can list which apps were found without probing again.

```bash
trustprune apps
trustprune apps --format json
```

An app that is not found is reported as `not-found`. Running `list`, `backup`, `restore`, `add`, or `allowlist` with `--app` for that app exits 1 with an `ERROR:` that names the app and what was looked for, for example `ERROR: firefox: store not found: no Firefox profile with a cert9.db or cert8.db`. Nothing is written. Every missing app store uses that one form, `<app>: store not found: no <thing> at <path>` when one path was expected (`certifi: store not found: no CA bundle at /path/cacert.pem`, `java: store not found: no cacerts at JAVA_HOME=/path`, `openssl: store not found: no CA bundle at /path/ca.pem`). Add `-v` to append a setup hint after a semicolon when the store has one, such as `nothing to back up` or `create or restore it before adding certificates`. Commands that sweep several browsers, such as `gen-allowlist --from browsers`, skip a browser that is not installed and print nothing about it.

| Flag | Meaning |
|------|---------|
| `--format json` | Emit a JSON array of `{name, found, path}` objects (default is a header row then one aligned line per store). An installed guide-only app adds `guide_only: true` (Foxit). A list-only store adds `read_only: true` (Chrome on macOS and Windows). |

Default short output looks like:

```text
APP       STATUS     PATH
chrome    found      /home/you/.pki/nssdb
firefox   not-found  -
poppler   found      /home/you/.pki/nssdb
java      not-found  -
certifi   found      /path/to/site-packages/certifi/cacert.pem
openssl   found      /etc/ssl/certs/ca-certificates.crt
ssl       not-found  -
```

STATUS is `found`, `not-found`, `guide only`, or `list only`. `list only` means trustprune lists the store and cannot change it: on macOS and Windows `chrome` is the built-in Chrome Root Store and its PATH reads `built-in Chrome Root Store v45`. `guide only` means the app is installed and trustprune will not read or write its trust data. For Foxit, PATH is the install (the `.exe` or the `.app` bundle), not a certificate file. For Acrobat, PATH is `addressbook.acrodata` when that file is found. Acrobat backup and restore copy the file. `list` prints a read-only trust settings report. `add`, `allowlist`, and `connect` print a pruning guide.

## discover

Walk a directory tree and report the CA bundles and truststores found under recognized file names. Discovery is read-only, makes no network calls, and runs no external programs. It does not load `--blocklist-url`.

```bash
trustprune discover [path]
trustprune discover /app --format json
trustprune --root /mnt/image discover
```

Without a path, the walk starts at the current directory. It recognizes vendored PEM bundles (`cacert.pem`, for example from certifi, pip, botocore, the AWS CLI, and gcloud, plus `ca-bundle.crt`, `ca-bundle.pem`, `ca-certificates.crt`, and `cert.pem`), Java `cacerts` and other `.jks` or `.p12` truststores, and NSS databases (`cert9.db`, `cert8.db`). A PEM file counts only when it holds at least one certificate that parses. A `.jks` or `.p12` file other than `cacerts` counts only when it holds at least one trusted certificate entry. The certificate count of a JKS keystore does not need its password. A PKCS#12 keystore is opened with `TRUSTPRUNE_JAVA_STOREPASS`, `changeit`, or an empty password; a `cacerts` file that opens with none of them is listed with an unknown count. A structurally valid `.p12` or `.pfx` file other than `cacerts` that opens with none of them is also listed with an unknown (`?`) count when its encrypted contents cannot be classified without the password, unless its unencrypted contents show a private key or no trusted certificate. Such a result is a candidate, not a confirmed truststore: a client bundle whose private key is encrypted can be listed this way, so check its trusted entries with the password, for example with `keytool -list`. `cert9.db` is counted from the database contents. A legacy `cert8.db` is listed with an unknown count.

Each store is listed once. When symlinks or hard links reach the same file by other paths, including hard links under other file names, those paths are listed in `aliases` in JSON output; the default table does not show them. When a directory is reached both directly and through a directory symlink, the direct paths are reported. Symlinks, both to files and to directories, are followed only when their target stays inside the walked tree, so symlink loops end and a subtree walk does not report stores outside the subtree. Unreadable files and directories found during the walk are skipped, but a requested path that cannot be listed or read is a runtime error (exit 1). A requested file is reported only when it is a recognized store. When the walk starts at the host `/`, `/proc`, `/sys`, and `/dev` are skipped.

With `--root <dir>`, the tree is an offline root filesystem, the optional path is a path inside it (default `/`), and reported paths are resolved paths inside the root. Absolute symlinks resolve inside the root, never on the host.

| Flag | Meaning |
|------|---------|
| `--format json` | Emit a JSON array of `{path, owner, kind, certificates, aliases}` objects (default is a header row then one aligned line per store). `certificates` is `null` when the count is unknown |

Default table output looks like:

```text
PATH                                                                    OWNER     KIND       CERTIFICATES
/app/.venv/lib/python3.12/site-packages/certifi/cacert.pem              certifi   pem        121
/app/.venv/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem  pip       pem        121
/etc/ssl/certs/ca-certificates.crt                                      system    pem        121
/usr/lib/jvm/java-21/lib/security/cacerts                               java      jks        90
```

On the host, the JSON paths can feed a per-path loop, using the command that matches each row's `kind`:

- `pem`: `trustprune list --app certifi --store <path>` for a certifi-style bundle, or `trustprune list --app openssl --bundle <path>` for an openssl bundle. `discover` also counts PEM blocks with the `TRUSTED CERTIFICATE` label, but `list` reads only `CERTIFICATE` blocks, so `list` can show fewer certificates than `discover` reports, or none when a bundle has only `TRUSTED CERTIFICATE` blocks.
- `jks` or `pkcs12`: `trustprune list --app java --store <path>`.
- `nss-cert9`: NSS stores are selected by their directory, not the database file. Use `trustprune list --app poppler --store <directory>` with the directory that contains the discovered `cert9.db`. If the reported file is named `cert9.db`, use the directory of the reported path, even when that file is a symlink: `list --app poppler --store <directory>` follows a `cert9.db` symlink, while the directory of the resolved target may have no `cert9.db` (for example, when `cert9.db` points to `sub/database.bin`). Otherwise, if the reported path is a file symlink under another name, resolve it first, for example with `readlink -f`, and use the directory that contains the resolved `cert9.db`.
- `nss-cert8`: the current per-path interface cannot list a legacy directory that contains only `cert8.db`, because `list --app poppler --store <directory>` requires a `cert9.db` in that directory. `list --store` is accepted for `poppler`, but not for `firefox` or `chrome`, and NSS stores are not available with `--root`.

For stores discovered with `--root <dir>`, the reported paths are paths inside that root, not host paths. Pass the same `--root` again. A Java keystore in the root can be listed by its discovered path:

```bash
trustprune --root /mnt/image discover --format json
trustprune --root /mnt/image list --app java --store /usr/lib/jvm/java-21/lib/security/cacerts
```

`--root` cannot be combined with `--store` except with `--app java`, and cannot be combined with `--bundle`. So a discovered certifi or openssl bundle inside a root cannot be selected by path with `--root`: `list --root` with `--app certifi` is read-only and reads the bundle it finds in the root, and `list --root` without `--app` reads the Linux platform store of the root. To read a PEM bundle inside the image by path, use the host path `<dir>/<path>`, for example `list --app certifi --store <dir>/<path>`. Use a path that is not a symlink, or resolve the symlinks inside the image first: an absolute symlink target inside the image is relative to the image root, so following the host path `<dir>/<symlink>` resolves an absolute target on the host instead and can read a different file or fail. Prefer the direct file path, and check symlinks with `readlink` inside the image.

## Acrobat

`--app acrobat` finds the newest per-user `addressbook.acrodata` on Windows and macOS. `trustprune apps` reports `found` and that path. `backup` and `restore` copy the file unchanged. They refuse while a process named Acrobat, AcroRd32, or AdobeReader is running. `list` prints a read-only report of the AATL download, the EUTL download, and Windows store trust (`iMSStoreTrusted`). It does not parse the address book. When no registry key, plist, or address book is found, `list` exits 1 with `ERROR: acrobat: store not found: no Acrobat or Reader registry key, preferences plist, or address book` on stderr and prints nothing on stdout. `add`, `allowlist`, and `connect` print where Acrobat trust comes from and do not edit the file. `--dry-run` on backup and restore prints the copy plan and does not write. `--store` is rejected.

The file lives under `%APPDATA%\Adobe\Acrobat\<ver>\Security` on Windows and `~/Library/Application Support/Adobe/Acrobat/<ver>/Security` on macOS. `DC` is newer than a numbered folder. A higher number is newer (`2024`, then `11.0`, then `10.0`). Linux is not probed.

Trusted Identities in that address book are where AATL and EUTL certificates are loaded. Remove a root in **Preferences > Signatures > Identities & Trusted Certificates > More > Trusted Certificates**. Turn off the AATL and EUTL downloads in Trust Manager so an update does not add it back. On Windows, Windows Integration can also trust the Windows certificate store. The address book format is **unverified**. Listing address book entries read-only was not attempted. The file is treated as opaque. `list` reads the settings from `HKCU\Software\Adobe\{Adobe Acrobat,Acrobat Reader}\<ver>\Security\cDigSig` on Windows and from `~/Library/Preferences/com.adobe.Acrobat.Pro.plist` or `com.adobe.Reader.plist` on macOS (`/usr/bin/defaults read`). It does not write the registry or a plist. Paths and the full steps are in [Platforms](platforms.md#acrobat).

## Android

`--app android` is guide only. `trustprune apps` always reports `guide only` (PATH is `-`). There is no host store to probe, and trustprune does not write to a device.

`list --app android --file <dir> --allowlist <path>` prints a disable report on a pulled cacerts directory: see [list](#list). `add`, `allowlist`, `backup`, `restore`, `create`, and `connect` print Settings and adb steps and exit 1. They do not write. `add`, `allowlist`, `backup`, and `restore` also accept `--dry-run` and print the same steps. `--store` is rejected.

To disable a system CA, open **Settings > Security > Encryption & credentials > Trusted credentials**, tap the certificate, and choose Disable. To uninstall a user CA, use the User tab and Uninstall. On a rooted device or emulator, `adb pull` can copy `/system/etc/security/cacerts` or `/apex/com.android.conscrypt/cacerts` for the list report. Paths, network security config, and remaining follow-up are in [Platforms](platforms.md#android) and the [research note](research/android.md).

## Foxit

`--app foxit` detects Foxit PDF Editor and Foxit PDF Reader on Windows and macOS. When one is installed, `trustprune apps` reports `guide only`. `list`, `add`, `allowlist`, `backup`, `restore`, and `connect` print where Foxit trust comes from and exit 1. They do not read or write a Foxit trust list, and `--dry-run` does not plan a change. When no Foxit install is found, `list --app foxit` exits 1 with `ERROR: foxit: store not found: no Foxit PDF Editor or Reader installation` and `connect --app foxit` exits 1 with `ERROR: problem getting certs for "foxit": foxit: store not found: no Foxit PDF Editor or Reader installation`, instead of the guide, and both print the guide otherwise.

Trust comes from the local Trusted Certificates list (**Protect > Sign & Certify > Trusted Certificates**), from Foxit Approved Trust List (FATL) downloads into that list, from European Union Trusted Lists (EUTL) downloads on Mac, and on Windows from the Windows certificate store when Windows Integration is on.

To remove a root, delete it or clear its trust in Trusted Certificates, then turn the download off so the next update does not add it back: **File > Preferences > Trust Manager**, clear **Load trusted certificates from Foxit server** (on by default, about every 28 days). On Mac, clear **Load trusted certificates from Foxit FATL / EUTL server** for both FATL and EUTL. On Windows, **File > Preferences > Signature** > **Windows Integration** trusts Windows store roots for signatures and certified documents. Removing a root there leaves the FATL copy in place.

The on-disk Trusted Certificates list is **unverified**. Paths, the admin policy, and the full steps are in [Platforms](platforms.md#foxit).

## Environment

| Variable | Meaning |
|----------|---------|
| `TRUSTPRUNE_JAVA_STOREPASS` | When set (non-empty after trim), used as the keystore password for every `keytool` call under `--app java` and for `create --format jks` or `pkcs12`. With `--root`, the same password (default `changeit`) opens the Java keystore inside the root, which is read and written in process without `keytool`. `discover` tries this password, then `changeit`, then an empty password to open PKCS#12 keystores. Custom values are passed with keytool `-storepass:env` (trimmed value in the child environment; sudo uses `--preserve-env`) so the password never appears in keytool or sudo argv and is not logged; the default `changeit` still uses `-storepass changeit`. Requires keytool `-storepass:env` (JDK 6+); the `-storepass:env` and JDK 6+ notes apply only to `keytool` calls. Leading/trailing whitespace is stripped; whitespace-only falls back to `changeit`. Apart from `discover`, no other passwords are guessed. There is no CLI flag for this. |
| `TRUSTPRUNE_NONINTERACTIVE` | When `1`, `true`, or `yes`, same as `--non-interactive`: privilege escalation uses `sudo -n` and never prompts. See [Non-interactive mode](#non-interactive-mode). |

## Non-interactive mode

`--non-interactive` (or `TRUSTPRUNE_NONINTERACTIVE=1`) is for unattended runs such as CI, configuration management, and image builds. It is a global flag, accepted before or after the subcommand. Privilege escalation then runs `sudo -n`, which never asks for a password, and trustprune never reads from a terminal. If root is needed and `sudo -n` cannot get it (no cached credentials, or no passwordless rule), the command exits 1 at once with a one-line `ERROR:` that names the command and the store path. If `sudo` is not installed, it fails instead of falling back to `su`, which would prompt. If root is needed and unavailable, the command exits 1. On Linux, an unattended `add` undoes the certificate files it wrote when the refresh fails, so a later refresh does not trust them. Other steps that ran before the escalation are not undone: on Linux, `allowlist` rewrites the store files before the refresh.

`--no-escalate` never runs `sudo` or `su`. Privileged steps run directly, so it suits builds that already run as root and rootless containers that can write their own store. If the step needs root and the process cannot write, it fails with a permission error and exit 1.

Without either flag, behavior is unchanged: `sudo` (or `su`) may prompt on the controlling terminal. Running as root is unchanged in every mode, because nothing escalates.

```
$ trustprune --non-interactive allowlist --file roots.yaml
$ TRUSTPRUNE_NONINTERACTIVE=1 trustprune restore
$ trustprune add --file corp-root.pem --no-escalate
```

## list

Show trusted certificates from the platform store, an app store, a local file, or a certificate bundle downloaded from a URL. `--url` downloads that bundle (PEM, DER, an Apple configuration profile, Mozilla `certdata.txt`, or a gzip-compressed form of those). It does not look up a live site.

```bash
trustprune list
trustprune list --count
trustprune list --app java
trustprune list --app java --store /path/to/cacerts
trustprune list --app certifi --store /path/to/venv/.../cacert.pem
trustprune list --app poppler
trustprune list --app poppler --store /path/to/nssdb
trustprune list --app okular
trustprune list --app openssl --bundle /path/to/ca-bundle.pem
trustprune list --file example.crt
trustprune list --file testdata/certdata.txt.gz
trustprune list --file roots.mobileconfig
trustprune list --file /tmp/android-cacerts
trustprune list --app android --file /tmp/android-cacerts --allowlist allowlist.yaml
# Downloads a PEM, DER, .mobileconfig, or Mozilla certdata.txt bundle, including gzip. Not a live TLS lookup.
trustprune list --url https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/ckfw/builtins/certdata.txt
trustprune list --url https://raw.githubusercontent.com/adamdecaf/trustprune/master/testdata/certdata.txt.gz
trustprune list --ui web --allowlist allowlist.json
trustprune list --ui web --allowlist https://trustprune.com/downloads/allowlists/mozilla-included.yaml
trustprune list --country US -v
```

| Flag | Meaning |
|------|---------|
| `--app <name>` | List from an application store |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: read that keystore, `cacert.pem`, or NSS directory instead of discovery. `list` output shows the chosen path |
| `--file <path>` | Without `--app`: list certificates from a local file (PEM, DER, an Apple configuration profile (`.mobileconfig`: unsigned XML or a signed CMS/PKCS#7 wrapper; the signature is not verified), Mozilla `certdata.txt`, or a gzip-compressed `.gz` of those; a gzip magic header is also accepted), or from a pulled Android cacerts directory of `<hash>.0` PEM or DER files, including `.crt`/`.cer`/`.der` exports of user-installed CAs. Binary plists are not parsed (convert with `plutil -convert xml1`). If a signed wrapper cannot be unwrapped, the error names the file and includes `openssl smime -verify -noverify -inform DER -in profile.mobileconfig -out profile.plist`. It does not include parser internals. A file that cannot be parsed is an error that names the path (exit 1), including with `--count`, and does not print `0`. Cannot be combined with `--app`, except `list --app android --file <dir> --allowlist <path>`. Use `--store` to override a java, certifi, or poppler path |
| `--bundle <path>` | With `--app openssl`: list that PEM CA bundle instead of discovery |
| `--url <endpoint>` | Download a certificate bundle and list it (not a TLS site lookup). PEM, DER, an Apple configuration profile, and Mozilla `certdata.txt` are accepted, including a gzip-compressed body (gzip magic or a `.gz` URL path). Decompressed size is capped the same way as `--file`. JSON sets `store` to `url` and `path` to that URL, with userinfo and query values redacted. A non-200 response is an error that names the redacted URL and the status (for example `response status 404 Not Found`). A 200 response with no certificates is an error that names the redacted URL; `trustprune chain <host> --remote` is suggested only when that body looks like HTML |
| `--count` | Print only the number of certificates |
| `--format <fmt>` | Output format: `table` (default), `long`, `json`, `openssl`, `observatory`, `tsv`. `long` is the multi-line dump. `tsv` writes the table as tab-separated values: a header and one row per certificate, separated by single tabs with no padding. SUBJECT, ISSUER, and SHA256-FINGERPRINT are printed in full, without the table's 40-character cuts or fingerprint preview. `-v` adds the verbose columns and always keeps the PATH column. A backslash, tab, newline, or carriage return in a field is written as `\\`, `\t`, `\n`, or `\r`. An unknown name is a usage error (exit 2) whose message lists the valid formats |
| `--out <path>` | Write the formatted output to `<path>` instead of stdout for every `--format` and for `--count`. Stdout stays empty |
| `-v`, `--verbose` | On the default table, show the full fingerprint, serial, source or store path (the URL for `list --url`, with userinfo and query values redacted), and hyphenated `NOT-BEFORE` / `NOT-AFTER`. SUBJECT and ISSUER are not truncated. Columns fit the longest header or cell and are separated by two spaces. When every row has the same path, print `PATH: <path>` above the table and omit the PATH column; mixed paths keep the column. DAYS stays numeric (including negative when expired). Also accepted globally (`trustprune -v list …`). On `list`, `-v` also adds `SUBJECT-C`, `COUNTRY`, and `OWNER` before `LABELS`. `SUBJECT-C` is the certificate Subject C. `COUNTRY` lists the countries named in the CCADB Geographic Focus for that root as ISO 3166-1 alpha-2 codes, joined with commas, and `OWNER` is the CCADB CA owner. Both come from the CCADB included-roots report and can differ from Subject C, for example a root with Subject C=BM whose CCADB focus is `USA, Global`. A certificate that is not in CCADB, or whose focus names no country (such as `Global`), shows `-` in `COUNTRY`; `-` in `OWNER` means the certificate is not in CCADB. In the table, `OWNER` is capped at 40 characters, with a mid-ellipsis when cut, so one long owner does not pad the column on every row; `list --format tsv -v` and `list --format json` keep the full owner |
| `--ui <type>` | Presentation: `cli` (default) or `web` (local page) |
| `--allowlist <path>` | With `--ui web`: local allowlist JSON or YAML, or an https URL, the same allowlist `allowlist --file` reads. Certificates that allowlist would keep start checked. Also required with `list --app android` (no `--ui web` needed): the ranked table lists certificates that allowlist would not keep, most important first |
| `--sha256 <hex>` | With `--allowlist`: SHA-256 of the allowlist file bytes (64 hex digits, any case, or `sha256sum` output). Checked before the allowlist is parsed. A mismatch is `<source>: sha256 mismatch: want <expected> got <actual>` (the allowlist path or the redacted URL) |
| `--signature <url or path>` | With `--allowlist`: detached minisign signature of the allowlist file bytes (local path or https URL). Requires `--pubkey`. Checked before the allowlist is parsed |
| `--pubkey <path or key>` | With `--signature`: minisign public key (local file or the key itself, not a URL) |
| `--country <XX>` | Show only certificates from one country: XX is the certificate Subject C or one of the countries named in its CCADB Geographic Focus (ISO 3166-1 alpha-2, any case). See [`--country`](#country-filter---country) |

`list --app android --file <dir> --allowlist <path>` is a guide-only report. It reads a pulled Android cacerts or `cacerts-added` directory the same way `list --file <dir>` does and prints the certificates that allowlist (and the built-in denylist) would not keep, most important first. The default output is a compact table with SUBJECT, REASON, DAYS, a 16-character SHA-256 preview, and LABELS, plus a footer of the form `N to disable of M`. REASON is a short disable reason such as `distrust 2024-11-30`, `blocklisted`, `denylist`, or `not allowlisted`; the date is `YYYY-MM-DD` only. Blocklist sources stay in LABELS (`deny`, `distrusted`, `blocklist:mozilla`, `p256-ca`, and the rest). `-v` / `--verbose` shows the full fingerprint, a PATH column (the file basename), numeric DAYS, untruncated SUBJECT, and the Settings and adb steps. Those steps are omitted without `-v`. `--format json` writes `to_disable`, `total`, and a `certificates` array in that same ranked order, with a short `reason`, `blocklists`, `distrust_after` (UTC RFC 3339, omitted when unset), and `labels`. `--count` prints how many certificates would be disabled (`N`); `--count --format json` is `{"count": N}`. Other `--format` values are usage errors (exit 2). This partly reverses an earlier choice (#460) that `--count` and a non-default `--format` were usage errors for this command. Denylist and blocklist hits (built-in denylist, then Chromium, Mozilla, OneCRL, Apple, CCADB removed, and Microsoft disabled) come first, then certificates not in the allowlist. User CAs (`.crt`/`.cer`/`.der` exports, or files in a `cacerts-added` directory) rank above system CAs, then earlier expiry. Ties break by subject, then SHA-256 fingerprint. trustprune does not write to the device. `--out` writes that report to a file and leaves stdout empty, the same as other `list` output. `add`, `allowlist`, `backup`, `restore`, `create`, and `connect` with `--app android` print the Settings and adb steps and exit 1 without writing. `--store` is rejected.

`list --ui web` shows each certificate on a local page with a keep switch. A checked switch means keep. With no `--allowlist`, every certificate starts checked. With `--allowlist`, a certificate starts checked when that allowlist would keep it. `--allowlist` may be a local YAML or JSON file or an https URL. `--sha256` is the SHA-256 of those file bytes (64 hex digits, or `sha256sum` output) and is checked before the page is built. A mismatch is `<source>: sha256 mismatch: want <expected> got <actual>` (the allowlist path or the redacted URL). `--signature` and `--pubkey` verify a detached minisign signature of those same bytes before the page is built (`--pubkey` is a local key file or the key itself, not a URL). **Download allowlist** builds a JSON allowlist of the checked certificates in the browser. An **Appearance** button in the header selects the appearance and names the selected mode, for example `Appearance: system`. Each click moves to the next mode: system, light, dark, then system again. Light and dark are saved in the browser (`localStorage` key `trustprune-theme`, and a cookie of the same name so a later launch on a new local port still sees the choice) and used on later visits, without a flash of the other appearance. Choosing system clears this port's saved choice and saves `system` in the cookie, which is shared by every local port, so another port does not bring back a light or dark choice it saved earlier. With system chosen, or with no saved choice, the page follows the system light or dark preference. The page is read-only and leaves the trust store unchanged. Apply the downloaded file with `trustprune allowlist --file`.

The header counts kept and dropped certificates. Search matches subject, issuer, or SHA256. Filters cover kept, dropped, expired, expiring within 90 days, and self-signed rows. Sort is by subject, NotAfter, or issuer. Select all and Select none change the keep switch for rows that are currently shown. Validity badges (Valid, Expiring soon, Expired, Not yet valid) are decided when the page is rendered.

In the default table, SUBJECT and ISSUER are capped at 40 characters, with a mid-ellipsis when cut so a distinguishing suffix (for example `- G2`) is kept. `-v` prints full names. In non-verbose table output, the DAYS cell shows `expired` when `NotAfter` is before now, `N!` when 0 ≤ days left < 90, and the plain day count otherwise. `-v` keeps numeric days on that same table. The default table includes a `LABELS` column. `LABELS` is `-` when none apply. Values come from the built-in denylist and the embedded Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists, and from the certificate's key type: `deny`, `distrusted` (a recorded Mozilla `CKA_NSS_SERVER_DISTRUST_AFTER` instant that has passed), `blocklist:chromium`, `blocklist:mozilla`, `blocklist:onecrl`, `blocklist:apple`, `blocklist:ccadb`, `blocklist:microsoft`, and `p256-ca` or `rsa2048-ca` (a CA certificate with an ECDSA P-256 or RSA-2048 key; a leaf is not labeled for either key policy). Several labels are joined with a comma and no spaces (`distrusted,blocklist:mozilla` or `blocklist:mozilla,p256-ca`). `--format json` keeps numeric `days` and adds boolean `expired`, plus `blocklists` (an array of `chromium`, `mozilla`, `onecrl`, `apple`, `ccadb`, and/or `microsoft`, omitted when empty), `distrust_after` (UTC RFC 3339, omitted when unset), and `labels` (the same values as the table, omitted when none apply). `--format long` prints one multi-line block per certificate. When any list label applies, that block includes a `Labels` line with the same tokens as the table (omitted when none apply). Every `list` format (table, long, json, and the others) uses the same order: subject (case-insensitive), then SHA-256 fingerprint.

### Country filter (`--country`)

`--country <XX>` shows only certificates from one country, given as an ISO 3166-1 alpha-2 code in any case (`us` and `US` are the same). A certificate is kept when XX is its Subject C or one of the countries named in its CCADB Geographic Focus, so both sources shown by `list -v` are used. A focus that names several countries matches any of them (`US,GB` matches US and GB). A certificate that is not in CCADB, or whose focus names no country (such as `Global`), is matched only by its Subject C. The filter applies to every `list` format, `--count`, `--out`, `--ui web`, and `list --app android`. When nothing matches, `list` prints an empty listing (exit 0), or `0` with `--count`. A value that is not two ASCII letters, including an empty value, is a usage error (exit 2). `list --app acrobat` prints a trust settings report rather than certificates, so combining it with `--country` is a usage error (exit 2).

## backup

Capture the current trust store so you can restore later. Allowlisting refuses to run without a prior backup for that store.

```bash
trustprune backup
trustprune backup --app java
trustprune backup --app java --store /path/to/cacerts   # Java keystore override; backup records its source keystore
trustprune backup --app certifi --store /path/to/venv/.../cacert.pem
trustprune backup --app chrome
trustprune backup --app firefox
trustprune backup --app poppler
trustprune backup --app poppler --store /path/to/nssdb
trustprune backup --app openssl
trustprune backup --app openssl --bundle /path/to/ca-bundle.pem
trustprune backup --app certifi
trustprune backup --if-changed            # skip when the store has not changed since the newest backup
trustprune backup --if-changed --keep 5   # and keep only the five newest backups of this store
```

Each backup is a `trustprune-backup-YYYYMMDDTHHMMSSZ` directory (UTC; `-2`, `-3`, … on a same-second collision) with a manifest beside it in the backup folder, named `.<backup>.trustprune-backup.json`. The manifest records the store type and path and a content hash of the store's certificates and their trust state (not labels such as Java keystore aliases). It is never written inside the copied store data, so a store file named `trustprune-backup.json` is backed up and restored like any other file. Java backups stay single `.bck` files with the manifest next to them as `<file>.trustprune-backup.json`.

`--if-changed` compares the current hash with the newest backup of the same store. When they are equal it prints only the path of that newest backup, the same way a plain `backup` prints only the path it wrote (with `-v` it prints `Backup skipped, <store> store unchanged since <path>` instead), and exits 0 without writing anything, so a scheduled `backup --if-changed` leaves one backup per distinct store state. Older backups without a manifest never match. If the store cannot be hashed, a warning is printed and the backup is taken.

`--keep N` runs after the backup (or the skip) and removes all but the newest N backups of this store, oldest first by the manifest's created time. Only `trustprune-backup-*` directories (and Java `.bck` files) whose manifest names this store, and whose `source` record (if any) agrees, are candidates. Pruning happens in the folder new backups are written to, never in the legacy `~/.cert-manage` tree. A backup that a running `allowlist --verify-hosts` or `--verify-file` may roll back to is never removed until that run finishes. The newest backup is never removed, and a backup created by the current run is always kept as the newest, even if the system clock moved backward and its name sorts before an existing backup. Backups without a manifest, backups of other stores, and any other files are left alone. With `-v` it prints `Removed old backup <path>` for each one; otherwise it prints only the backup path, as a plain `backup` does. With `--dry-run` it prints `dry-run: would remove old backup <path>` for each one and deletes nothing. `N` below 1 is a usage error (exit 2).

| Flag | Meaning |
|------|---------|
| `--app <name>` | Back up that application's store instead of the platform |
| `--store <path>` | Java: back up that keystore instead of searching `JAVA_HOME`. Certifi: back up that `cacert.pem` instead of discovery. Poppler: back up that NSS directory (`-nssdir`) instead of discovery |
| `--bundle <path>` | With `--app openssl`: back up that PEM CA bundle instead of discovery. The backup records the path |
| `--if-changed` | Skip the backup (exit 0) when the newest backup of this store has the same content hash |
| `--keep <N>` | After backing up, remove all but the newest N trustprune backups of this store. N must be 1 or more |
| `--dry-run` | Print what would be backed up (and, with `--keep`, what would be removed); creates and deletes nothing |

See [Backup and restore](backup-restore.md) for where files land.

## restore

Revert to a backup. With no `--backup`, uses the latest backup for that store.

If no backup exists, `restore` (and `restore --dry-run`) refuses before writing anything and exits 1, for example `ERROR: no backup for linux in ~/.trustprune/linux; run: trustprune backup`. For app stores the hint is `trustprune backup --app <name>`. For `restore --app openssl --bundle <pem>`, the hint names that PEM and the suggested command includes `--bundle <pem>`. When a latest openssl backup was recorded for a different PEM, the error also says so and mentions `--backup <dir> --force`.

For **java**, **certifi**, and **poppler**, `--store` is the store to restore into — the same meaning as on `backup` / `list` / `connect`. `--backup` selects the backup source. Each backup records the store path it came from; restoring into a different path is refused before any write unless `--force` is given.

For **openssl**, `--bundle <pem>` is the live PEM to restore into. `--backup` stays the backup source; automatic selection runs only when `--backup` is not set. With `--bundle` and no `--backup`, only a backup recorded for that PEM is selected. If none matches, the error names the bundle (`no backup for <pem>`) and suggests `trustprune backup --app openssl --bundle <pem>`. When a latest openssl backup was recorded for a different PEM, the error includes `(latest openssl backup is for <other>; use --backup <dir> --force)`. PEM backups record that path; restoring a backup into a different PEM (an explicit `--backup`) is refused before any write unless `--force`. Without `--bundle`, automatic restore follows discovery. A discovered PEM uses the newest backup recorded for that file, or a legacy backup with no `source`; a backup recorded for a different PEM is refused unless `--force`. A discovered cert directory ignores PEM backups that record a `source` and uses the newest remaining backup. Restore into a cert directory refuses a PEM bundle backup (one that has a `source` file), including an explicit `--backup`.

For **firefox**, **poppler**, **okular**, and Linux **chrome** (NSS), backup records the profile directory in a `source` file inside the backup. Restoring into a different profile is refused before any write unless `--force`. A backup with no recorded profile (an older release, or a legacy single file) is refused the same way unless `--force`. The `source` file is not copied onto the live profile and is never selected as a backup.

```bash
trustprune restore
trustprune restore --backup /path/to/backup
trustprune restore --app java
trustprune restore --app java --store /path/to/cacerts
trustprune restore --app java --store /path/to/cacerts --backup /path/to/cacerts-<ts>.bck
trustprune restore --app certifi --store /path/to/venv/.../cacert.pem
trustprune restore --app poppler --store /path/to/nssdb
trustprune restore --app chrome
trustprune restore --app openssl
trustprune restore --app openssl --bundle /path/to/ca-bundle.pem
trustprune restore --app openssl --bundle /path/to/ca-bundle.pem --backup ~/.trustprune/openssl/trustprune-backup-YYYYMMDDTHHMMSSZ
trustprune restore --app java --dry-run
```

| Flag | Meaning |
|------|---------|
| `--app <name>` | Restore that application's store |
| `--store <path>` | Java/certifi/poppler: store to restore into |
| `--backup <path>` | Explicit backup to restore from (directory or file, depending on the store) |
| `--bundle <path>` | With `--app openssl`: PEM CA bundle to restore into. `--backup` remains the backup source |
| `--force` | Allow restoring a backup into a different store path than it was taken from (java, certifi, poppler, openssl `--bundle`, and NSS firefox/chrome/okular). Also allows an NSS backup that has no recorded profile. |
| `--dry-run` | Print the plan without writing |


## Darwin `/etc/ssl/cert.pem` (`--app ssl`)

On macOS, CLI tools (curl, git, python3, …) trust `/etc/ssl/cert.pem` and ignore Apple keychain blocks. Manage that bundle with `--app ssl`:

```bash
trustprune list --app ssl
trustprune backup --app ssl
trustprune allowlist --app ssl --file allowlist.yaml --dry-run
trustprune allowlist --app ssl --file allowlist.yaml
trustprune restore --app ssl
trustprune restore --app ssl --backup ~/Library/trustprune/ssl/trustprune-backup-YYYYMMDDTHHMMSSZ/cert.pem
```

Writes stage into a sibling temp dir, copy the live file aside to `.restore-old`, then rename over the destination (sudo when needed); a leftover `.restore-old` is refused rather than deleted. An empty allowlist result is refused. After a successful write, trustprune records a content hash; if a later macOS update restores Apple's copy, `list --app ssl` prints a one-line warning. Re-apply with `backup --app ssl` then `allowlist --app ssl --file …`, or `restore --app ssl` to put back your pruned backup.

PEM parsing uses Go's `x509.ParseCertificate`, then a `cryptobyte` fallback that reads subject, issuer, serial, and validity (so Apple's negative-serial roots list and allowlist like any other cert, without GODEBUG). Blocks that still cannot be read print a warning to stderr naming the PEM block and are skipped for list; `add` and `allowlist` write those raw PEM blocks back unchanged in their original order.


## Python certifi (`--app certifi`)

Python's [certifi](https://github.com/certifi/python-certifi) package ships a Mozilla CA bundle (`cacert.pem`) used by requests and many other libraries. Manage that bundle with `--app certifi`.

Path discovery (first existing wins):

1. `--store <cacert.pem>` on `list`, `backup`, `connect`, `restore`, `add`, and `allowlist` (one bundle per venv)
2. `python3 -c 'import certifi; print(certifi.where())'` (then `python`)
3. The same probe against `pip._vendor.certifi`
4. Common `site-packages/certifi/cacert.pem` fallbacks

On `add`, `--file` is the certificate to import. On `allowlist`, `--file` is the allowlist YAML/JSON. Pass `--store` to target a venv bundle for those commands. For `restore`, pass `--store` as the venv's `cacert.pem` (same as `backup` / `list`); use `--backup` to pick a specific backup.

Some Linux distros patch certifi so `where()` returns the system CA bundle (for example `/etc/ssl/certs/ca-certificates.crt`). That path is still managed as a PEM file. Upstream installs keep a dedicated `cacert.pem` beside the package.

```
trustprune list --app certifi
trustprune list --app certifi --store /path/to/venv/lib/python3.12/site-packages/certifi/cacert.pem
trustprune backup --app certifi
trustprune backup --app certifi --store /path/to/venv/lib/python3.12/site-packages/certifi/cacert.pem
trustprune add --file cert.pem --app certifi --store /path/to/cacert.pem
trustprune allowlist --app certifi --store /path/to/venv/.../cacert.pem --file allowlist.yaml --dry-run
trustprune allowlist --app certifi --store /path/to/venv/.../cacert.pem --file allowlist.yaml
trustprune restore --app certifi
trustprune restore --app certifi --store /path/to/venv/lib/python3.12/site-packages/certifi/cacert.pem
```

Writes reuse the same atomic sibling-temp install as `--app ssl` / `--app openssl` (copy aside to `.restore-old`, refuse a leftover aside, refuse an empty allowlist result). Restore with no backup refuses before any filesystem write.

## OpenSSL CA bundles (`--app openssl`)

curl, git, and the OpenSSL libraries read a PEM bundle or a hashed cert directory — not the Darwin keychain and not always the same file as the Linux platform store. Manage that location with `--app openssl`.

Path resolution uses the first existing of:

1. `SSL_CERT_FILE` (if set)
2. `CURL_CA_BUNDLE` (if set)
3. LibreSSL, when it is present, ahead of OpenSSL paths. Present means a Homebrew LibreSSL binary exists (`/usr/local/opt/libressl/bin/openssl` on Intel, `/opt/homebrew/opt/libressl/bin/openssl` on Apple Silicon) or `openssl version` starts with `LibreSSL`. Darwin `/usr/bin/openssl` is Apple's LibreSSL and does not count. Candidates, in order: `/usr/local/etc/libressl/cert.pem`, `/opt/homebrew/etc/libressl/cert.pem`, `/usr/local/etc/libressl/certs`, `/opt/homebrew/etc/libressl/certs`, then the OpenBSD/Alpine bundle `/etc/ssl/cert.pem`.
4. Distro/Homebrew OpenSSL defaults (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, Homebrew `.../etc/openssl/certs` and `openssl@3` / `openssl@1.1` variants)
5. `git config --get http.sslCAInfo` (best-effort; git errors are ignored)

Darwin `/etc/ssl/cert.pem` is **not** selected as an openssl default. Use `--app ssl` for that file.

```bash
trustprune list --app openssl
trustprune list --app openssl --bundle /path/to/ca-bundle.pem
trustprune add --file cert.pem --app openssl --bundle /path/to/ca-bundle.pem
trustprune connect --app openssl --bundle /path/to/ca-bundle.pem example.com
trustprune chain --app openssl --bundle /path/to/ca-bundle.pem --file leaf.pem
trustprune chain --app openssl --bundle /path/to/ca-bundle.pem leaf.pem
trustprune backup --app openssl
trustprune backup --app openssl --bundle /path/to/ca-bundle.pem
trustprune allowlist --app openssl --file allowlist.yaml --dry-run
trustprune allowlist --app openssl --file allowlist.yaml
trustprune allowlist --app openssl --file allowlist.yaml --bundle /path/to/ca-bundle.pem
trustprune restore --app openssl
trustprune restore --app openssl --bundle /path/to/ca-bundle.pem
```

`--bundle <pem>` skips path discovery and must name an existing PEM file. It does not select a hashed cert directory. `list`, `add`, `allowlist`, `backup`, `restore`, `create`, `chain`, and `connect` all accept it. On allowlist, `--file` is still the allowlist. On add, `--file` is the certificate to import. On restore, `--backup` is the backup source; a backup taken from a different PEM is refused unless `--force`. If `--backup` is omitted and no backup was recorded for this PEM, the error names the bundle and suggests `trustprune backup --app openssl --bundle <pem>` (and `--backup <dir> --force` when a latest backup is for a different PEM).

A PEM file is rewritten like `--app ssl` (atomic install, refuse empty bundle). Backups of a PEM file record its path in `source`. A cert directory lists `*.pem`/`*.crt`, backups mirror the directory, remove deletes non-matching cert files, and rehash runs after add (required) and after remove/restore when a tool is present. LibreSSL runs `<openssl> certhash <dir>` with the binary above. Otherwise `c_rehash` is used (`/usr/bin/c_rehash`, Homebrew openssl prefixes). Pass the PEM file to `--bundle` when you want that file rather than the discovered directory.


## pdfsig / poppler (`--app poppler`)

pdfsig and other poppler NSS users trust an NSS database. `--app poppler` uses that database. `list` shows the chosen path (verbose table `PATH`, and JSON `path`). `apps` prints the same path in the PATH column.

`--store <dir>` is poppler's `-nssdir` and skips discovery. Otherwise the directory is chosen the same way as poppler's `NSSSignatureConfiguration::setNSSDir`: the newest Firefox profile whose name contains `default` and that has a regular non-empty `cert9.db` (a cert8-only profile is skipped) when `certutil -L -d sql:<dir>` succeeds, or when certutil cannot be found or run. A profile that fails that probe falls back to `~/.pki/nssdb` (a failed Firefox open does not try `/etc/pki/nssdb`). With no cert9 profile, `/etc/pki/nssdb` is used when it contains a regular non-empty `cert9.db` and the probe succeeds or certutil cannot be found or run; otherwise `~/.pki/nssdb`. `apps` marks poppler found only when that chosen directory contains `cert9.db`. `list` still shows the chosen path.

Backup, restore, add, and allowlist use the same NSS code as `--app firefox`. Allowlist refuses when this directory has no backup of its own and the newest backup was recorded for a different directory, unless `--force`. List includes built-in `libnssckbi` roots. A root that exists only in that module is distrusted with a `p,p,p` override on the internal token.

```bash
trustprune list --app poppler
trustprune list --app poppler -v
trustprune list --app poppler --store /path/to/nssdb
trustprune backup --app poppler
trustprune backup --app poppler --store /path/to/nssdb
trustprune allowlist --app poppler --store /path/to/nssdb --file allowlist.yaml --dry-run
```

### Evince and Papers

Evince and Papers are not `--app` values.

**Papers** ([pps-poppler.c](https://gitlab.gnome.org/GNOME/papers/-/blob/18958ac9397bed07bb6c9a1d62331422c9fc0d95/libdocument/backend/pdf/pps-poppler.c), checked at `18958ac9`) validates signatures with poppler and leaves the NSS directory unset. The effective backend is `POPPLER_SIGNATURE_BACKEND` when set, otherwise poppler's compile-time default (NSS when that backend was built first; [CryptoSignBackend.cc](https://gitlab.freedesktop.org/poppler/poppler/-/blob/master/poppler/CryptoSignBackend.cc)). When the effective backend is NSS, `--app poppler` is the host store Papers uses, including list, backup, allowlist, and restore. A sandboxed Papers install (for example Flatpak) can use a different `XDG_CONFIG_HOME` and therefore a different NSS database than host `--app poppler`; confirm that install's database path before relying on pruning. When the effective backend is GPG, Papers reads `$GNUPGHOME` (default `~/.gnupg`; [GPGMECryptoSignBackend.cc](https://gitlab.freedesktop.org/poppler/poppler/-/blob/master/poppler/GPGMECryptoSignBackend.cc)). That store is report-only, the same as poppler's GPG backend: trustprune does not list or prune `trustlist.txt`.

**Evince** ([ev-poppler.c](https://gitlab.gnome.org/GNOME/evince/-/blob/e822030005f22231052667d51398a84327004924/backend/pdf/ev-poppler.c) and [ev-form-field.c](https://gitlab.gnome.org/GNOME/evince/-/blob/e822030005f22231052667d51398a84327004924/libdocument/ev-form-field.c), `main` at `e822030`) maps signature form fields and has no signature-validation call ([bug 614929](https://bugzilla.gnome.org/show_bug.cgi?id=614929)). There is no trust store to prune. If Evince adds validation later, reopen [issue #391](https://github.com/adamdecaf/trustprune/issues/391).

The [platforms page](platforms.md) has the same coverage with the source links.

## Okular (`--app okular`)

Okular's poppler generator trusts an NSS database or a GPG (gpgsm) store. `--app okular` reads `okular-generator-popplerrc` group `[Signatures]`. It merges matching files from `$XDG_CONFIG_DIRS` (default `/etc/xdg` on Unix) with the user file last (`$XDG_CONFIG_HOME/okular-generator-popplerrc` when `XDG_CONFIG_HOME` is an absolute path, otherwise `~/.config/okular-generator-popplerrc`), so the user file overrides each key. That lookup follows KConfig convention. Flatpak, Snap, and other sandboxed config locations are **unverified**.

The effective signature backend is `SignatureBackend` if that key is set, otherwise `POPPLER_SIGNATURE_BACKEND`, otherwise NSS, which is poppler's usual compiled default (NSS is built first). A prebuilt trustprune binary cannot read the host poppler compile-time default; if that default is GPG, set `SignatureBackend` or `POPPLER_SIGNATURE_BACKEND`. Keys marked `[$e]` are environment-expanded; if `SignatureBackend` cannot be expanded to NSS or GPG, trustprune refuses NSS operations. `list` shows which DB or backend was used (verbose table `PATH`, JSON `path`; a GPG backend is reported in the error and as PATH `GPG`).

When the backend is **NSS**: `UseDefaultCertDB=false` uses `DBCertificatePath` as the NSS directory. A `file://` URL is converted to a filesystem path, including percent-encoded characters. Otherwise the directory is the same lookup as [`--app poppler`](#pdfsig--poppler---app-poppler). `apps` marks okular found only when that directory contains a regular non-empty `cert9.db`. Backup, restore, add, and allowlist use the same NSS code as poppler, including the recorded-profile restore and allowlist guards.

When the backend is **GPG**: `list`, `add`, `allowlist`, `backup`, `restore`, and `connect` report that the backend is GPG and exit 1 without reading or writing a gpgsm store. `apps` shows `guide only` with PATH `GPG`. `--dry-run` does not plan a change.

```bash
trustprune list --app okular
trustprune list --app okular -v
trustprune backup --app okular
trustprune allowlist --app okular --file allowlist.yaml --dry-run
```

## allowlist

Distrust certificates that are **not** on the allowlist. Requires `--file` and a prior backup. With no backup, `allowlist` (and `allowlist --dry-run`) refuses before writing anything and exits 1, for example `ERROR: no backup for openssl in ~/.trustprune/openssl; run: trustprune backup --app openssl` (platform stores suggest `trustprune backup`). With `--app openssl --bundle <pem>`, that hint names the bundle and the suggested command is `trustprune backup --app openssl --bundle <pem>`. When a latest openssl backup was recorded for a different PEM, the error also says so and mentions `--backup <dir> --force`. For firefox, poppler, okular, and Linux chrome, a newest backup recorded for a different NSS directory does not count as a backup of this directory. The error tells you to run `trustprune backup` for this store. `--force` allows the allowlist anyway. Always applies Chromium's certificate blocklist, Mozilla's `certdata.txt` blocklist, Mozilla OneCRL, Apple's published blocked-certificate list, the CCADB Mozilla Removed CA Certificate Report (except removals that are only expiry or a voluntary / CA-requested withdrawal), the CCADB Microsoft Included CA Certificate Report (roots whose Microsoft Status is Disabled), and a built-in denylist of known-distrusted roots and their public keys, including the compromised eMudhra G3 intermediates, so those CAs are never kept (cannot be disabled). `gen-allowlist` skips denylisted CAs and prints a `NOTE:` for each one. `--drop-p256-ca` (default off; alias `--strict`) also drops CA certificates that use an ECDSA P-256 key, based on the certificate's key type, even when this allowlist names them. A leaf (site) certificate with a P-256 key is not dropped for this reason. This is ahead of Chrome's planned distrust of those CA keys at 00:00 UTC on 15 March 2027. `--drop-rsa2048-ca` (default off; alias `--strict-keys`) does the same for CA certificates that use an RSA-2048 key. That mode is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. A leaf (site) certificate with an RSA-2048 key is not dropped for this reason.

Allowlist files are YAML or JSON with optional `fingerprints` (SHA-256; matching ignores case, colons, and spaces) and `countries` (ISO 3166-1 alpha-2). `--file` may be a local path or an https URL. `http://` and any other scheme are rejected. The download is capped at 1 MiB and uses a 30 second timeout. Redirects are followed only when they stay on https. `--sha256` is optional and is the SHA-256 of the allowlist file bytes (64 hex digits, any case, or `sha256sum` output). A mismatch is an error (`<source>: sha256 mismatch: want <expected> got <actual>`, where source is the allowlist path or the redacted URL) and the allowlist is not parsed. `--signature` is an optional detached minisign signature of those same bytes, as a local path or an https URL, and requires `--pubkey`, a local minisign public key file or the key itself (not a URL). A missing, mismatched, or invalid signature is an error and the allowlist is not parsed. Signature downloads use the same https rules, 30 second timeout, redaction, and 1 MiB cap as `--file`. `--signature` and `--pubkey` must both be set or both omitted.

```bash
trustprune allowlist --file allowlist.yaml
trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --dry-run
trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml
trustprune allowlist --file https://trustprune.com/downloads/allowlists/web.yaml --dry-run
trustprune allowlist --file allowlist.yaml --signature allowlist.yaml.minisig --pubkey minisign.pub
trustprune allowlist --file allowlist.json --app java
trustprune allowlist --app java --store /path/to/cacerts --file allowlist.yaml
trustprune allowlist --file allowlist.yaml --app openssl --bundle /path/to/ca-bundle.pem
trustprune allowlist --file allowlist.yaml --backup
trustprune allowlist --file allowlist.yaml --dry-run
trustprune allowlist --file allowlist.yaml --dry-run -v
trustprune allowlist --file allowlist.yaml --count
trustprune allowlist --file allowlist.yaml --dry-run --count
trustprune allowlist --file allowlist.yaml --drop-p256-ca --dry-run
trustprune allowlist --file allowlist.yaml --drop-rsa2048-ca --dry-run
```

`--dry-run` prints the plan and does not change the store. Kept certificates are listed in an aligned SUBJECT/SHA256 table, sorted by subject (case-insensitive) then SHA-256, the same way as `list`. Unparsable PEM blocks that would be kept are listed after that table, as `unparsable PEM block (N bytes)`, and are not included in the counts. The output ends with `dry-run: no changes made` and `dry-run: N kept, M removed`, plus `, K unmatched` when fingerprints in the allowlist equal no certificate in the store, and `, P allowlisted but blocked (<source>=<n>, ...)` when the allowlist named certificates that a built-in denylist or blocklist still removed (for example `(mozilla=4)` or `(deny=1, mozilla=3)`). Only sources that blocked at least one certificate are listed, each with how many it blocked; a certificate blocked by several sources counts once in P and once under each source. `-v` / `--verbose` replaces the Kept table with one table of all certificates, with ACTION, SUBJECT, SHA256, and REASON columns, sorted like `list`. ACTION is `keep` for a kept certificate and `remove` or `distrust` for a removed one, plus a note such as `from <path>`, `(alias …)`, or `(nick …)` depending on the store. When the note's path, alias, or nick has whitespace other than single spaces between words, such as repeated spaces, leading or trailing whitespace, tabs, or newlines, or starts with a double quote, it is shown in Go-quoted form with each space written as `\x20` (for example `from "/etc/ssl/two\x20\x20spaces.pem"`), which keeps the table on one line per certificate, keeps spaces from looking like the gap between columns, and can be read back exactly with `strconv.Unquote`. REASON lists why a removed certificate was removed (`not in allowlist`, `blocklist:mozilla`, `deny`, or a comma-separated combination) and is empty for a kept certificate. SUBJECT is capped at 40 characters, the same as the `list` table, with a mid-ellipsis when cut. The Kept table in the default (non-verbose) plan uses the same 40-character cap. `-v` also lists those unmatched fingerprints under `Unmatched allowlist entries:`, in file order, once each. Those detail lines and the unmatched list are omitted by default. Every command accepts `-v`/`--verbose`; among dry-run commands, only `allowlist` uses it for extra details. `add`, `backup`, and `restore` keep their existing dry-run output.

Fingerprints in the allowlist that equal no certificate in the store are counted in that summary as `, K unmatched`. The count is omitted when every fingerprint matches. Certificates the allowlist named but a built-in denylist or blocklist still removed are counted as `, P allowlisted but blocked (<source>=<n>, ...)`. That count is omitted when there are none. `-v` / `--verbose` also lists unmatched fingerprints under `Unmatched allowlist entries:`, in file order, once each, and, on a dry-run, prints kept and removed certificates in one ACTION SUBJECT SHA256 REASON table with the reason for each removed certificate in REASON. On a dry-run the unmatched list and the table are printed above the closing lines, so the summary stays last. A real run prints `Allowlist completed successfully`, then that list when `-v` is set, then a final line `N removed, M kept`, plus the unmatched and blocked clauses when they apply. `N` is how many certificates were removed or distrusted. `M` is how many were kept. Unparsable PEM blocks are in neither number.

`--count` prints only `N`, one integer on stdout. It does not print the plan, the unmatched list, or the success line. The allowlist is still applied unless `--dry-run` is set. Exit codes are unchanged. `--format table` (the default) is the text plan. `--format json` writes a pretty-printed dry-run plan with `store`, `path`, `dry_run`, `kept`, `removed`, and (when present) `blocked`, `unmatched`, `unparsable_kept`, `extras`, `blocked_sources`, and `blocked_counts` (source name to how many allowlisted certificates it blocked). Each certificate object has `sha256` and `subject`; removed and blocked objects also have `reason` and, when applicable, `blocklists` (built-in blocklist hits) and `policies` (the enabled key policies, `p256-ca` and `rsa2048-ca`, that apply to the certificate). `blocklists` and `policies` are omitted when they are empty, for example for an unlisted P-384 certificate removed without strict flags. Reasons are always included in JSON; `-v` has no effect with `--format json`. `--count --format json` prints `{"count": N}`. A real run with `--format json` writes a compact object with `dry_run`, `removed`, `kept`, and the unmatched/blocked fields when they apply. An unknown format is a usage error.

### Checking for pending changes

`allowlist --check` answers "would allowlist change this store?" with the exit status, so a scheduled job or configuration-management tool can detect drift without touching the store. It plans exactly like `--dry-run` (the plan, `--format json`, and `--count` print the same way, and `--check` wins if both flags are given), writes nothing, and needs no backup.

```bash
trustprune allowlist --file allowlist.yaml --check            # 0: nothing pending, 3: changes pending
trustprune allowlist --file allowlist.yaml --check --count    # also prints how many
```

Exit status `0` means no change is pending. Exit status `3` means at least one trusted certificate is not on the allowlist, so a real run would remove or untrust it. Only those certificates count. A certificate the store already distrusts, an unparsable entry that is left in place, and an allowlist fingerprint that matches nothing in the store do not. A store that is missing or cannot be read is an error and exits 1, not 3. After a successful real run, the same `--check` exits 0. Exit status `4` is used by `allowlist --verify-hosts` and `--verify-file` when verification failed and the store was rolled back.

Configuration-management tools can use the status to decide whether to apply the allowlist. Treat `0` as clean and `3` as drift, and treat `1` and `2` as errors that must stop the run instead of applying changes.

Ansible, where the check decides whether the apply reports a change:

```yaml
- name: Check whether the trust store matches the allowlist
  ansible.builtin.command: trustprune allowlist --file /etc/trustprune/allowlist.yaml --check
  check_mode: false
  register: trustprune_check
  changed_when: trustprune_check.rc == 3
  failed_when: trustprune_check.rc not in [0, 3]

- name: Apply the allowlist
  ansible.builtin.command: trustprune allowlist --file /etc/trustprune/allowlist.yaml
  when: trustprune_check.rc == 3
```

Chef, where one `execute` has a `not_if` guard that runs `allowlist --check` once and records its exit status, and a command that reads the recorded status instead of checking again:

<!-- chef-allowlist-check:start -->
```ruby
execute "trustprune allowlist" do
  command "/bin/sh -c 'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; status=$(cat \"$state\" 2>/dev/null); if ! rm -f \"$state\" || [ -e \"$state\" ]; then echo \"trustprune: cannot remove $state, so the recorded check status is not used\" >&2; exit 1; fi; case $status in 3) exec \"$trustprune\" allowlist --file \"$file\" ;; *) echo \"trustprune allowlist --check did not report pending changes (recorded status: ${status:-none})\" >&2; exit 1 ;; esac'"
  not_if "/bin/sh -c 'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; mkdir -p /var/lib/trustprune && { rm -f \"$state\" || : > \"$state\"; } || exit 1; \"$trustprune\" allowlist --file \"$file\" --check; status=$?; tmp=$(mktemp \"$state.XXXXXX\") && echo \"$status\" > \"$tmp\" && mv -f \"$tmp\" \"$state\" || exit 1; test \"$status\" -eq 0'"
end
```
<!-- chef-allowlist-check:end -->

Puppet, with the same guard as `unless` and the same command:

<!-- puppet-allowlist-check:start -->
```puppet
exec { 'trustprune allowlist':
  command => '/bin/sh -c \'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; status=$(cat "$state" 2>/dev/null); if ! rm -f "$state" || [ -e "$state" ]; then echo "trustprune: cannot remove $state, so the recorded check status is not used" >&2; exit 1; fi; case $status in 3) exec "$trustprune" allowlist --file "$file" ;; *) echo "trustprune allowlist --check did not report pending changes (recorded status: ${status:-none})" >&2; exit 1 ;; esac\'',
  unless  => '/bin/sh -c \'trustprune=/usr/local/bin/trustprune; file=/etc/trustprune/allowlist.yaml; state=/var/lib/trustprune/allowlist-check.status; mkdir -p /var/lib/trustprune && { rm -f "$state" || : > "$state"; } || exit 1; "$trustprune" allowlist --file "$file" --check; status=$?; tmp=$(mktemp "$state.XXXXXX") && echo "$status" > "$tmp" && mv -f "$tmp" "$state" || exit 1; test "$status" -eq 0\'',
  returns => 0,
}
```
<!-- puppet-allowlist-check:end -->

In all three examples, exit 0 does nothing, exit 3 applies the allowlist, and exit 1 or 2 fails the run without applying. The Ansible check task sets `check_mode: false`, so it still runs when the playbook runs with `--check`. It registers its result, fails on any status other than 0 or 3, and the apply task runs only when the registered status is 3.

In the Chef and Puppet examples, `allowlist --check` runs exactly once per run, in the guard. The guard first removes any status file left by an earlier run, or empties it if it cannot be removed, and stops recording if it can do neither. It then runs the check and writes its exit status to `/var/lib/trustprune/allowlist-check.status`, creating the directory if needed and writing a temporary file that it renames into place. The guard exits 0 only when the check exits 0. In that case the command does not run, and the resource reports no change.

When the guard exits nonzero, the command runs and reads the recorded status without running the check again, then removes the status file, and if it cannot remove the file or the file is still there, it prints an error and exits 1 without applying, so a stale status left in a directory that has become read-only cannot cause an apply. If the status is 3, the command runs the apply and exits with the apply's status, so the resource reports a change only when the apply ran. For any other recorded status, or when the status file is missing, the command prints an error and exits 1. A check that exits 1 or 2 therefore fails the run, and a later change in the store cannot turn that error into an apply or a success. These examples run as root, because writing `/var/lib/trustprune` needs root and the apply changes a system store.

On Firefox and other NSS stores, a certificate already marked `p,p,p` is not planned again. A certificate prohibited only for SSL, such as `p,C,C`, is still planned, because allowlist sets `p,p,p`. On macOS, a root that already has an unrestricted Never Trust setting for SSL, for that same certificate, in the admin or system trust settings is not planned again. A Never Trust setting that applies only to another use, such as S/MIME, a per-user setting, a setting for a different certificate with the same name, or an `sslClient` setting, does not count. When a certificate has several settings, the first one that applies to SSL decides, even when its result is Unspecified, which neither trusts nor distrusts. If the admin or system trust settings cannot be read, `allowlist` fails with an error instead of planning. Both fixes change the `--dry-run` counts for those stores: the removed count no longer includes certificates that are already distrusted, so a second run reports 0.


```text
dry-run: would remove certificates from certifi at /tmp/cacert.pem
Kept:
SUBJECT       SHA256
CN=Also Keep  efgh...
CN=Keep Me    abcd...
  unparsable PEM block (12 bytes)
dry-run: no changes made
dry-run: 2 kept, 3 removed, 1 unmatched
```

```text
3 removed, 2 kept, 1 unmatched
```

```text
3
```

| Flag | Meaning |
|------|---------|
| `--file <path>` | **Required.** Local allowlist YAML or JSON, or an https URL |
| `--sha256 <hex>` | SHA-256 of the allowlist file bytes (64 hex digits, any case, or `sha256sum` output). Checked before the allowlist is parsed. A mismatch is `<source>: sha256 mismatch: want <expected> got <actual>` (the allowlist path or the redacted URL). Requires `--file` |
| `--signature <url or path>` | Detached minisign signature of the allowlist file bytes, a local path or an https URL. Checked before the allowlist is parsed. Requires `--file` and `--pubkey` |
| `--pubkey <path or key>` | Minisign public key for `--signature`: a local file or the key itself, not a URL. Requires `--signature` |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: operate on that keystore, `cacert.pem`, or NSS directory. Independent of `--file` |
| `--app <name>` | Apply against an application store |
| `--bundle <path>` | With `--app openssl`: PEM CA bundle to edit instead of discovery. Requires a backup recorded for that file. If none exists, the error names the bundle and suggests `trustprune backup --app openssl --bundle <path>` |
| `--dry-run` | Print the plan without writing. Lists kept certificates in a sorted SUBJECT/SHA256 table, then ends with `dry-run: no changes made` and `dry-run: N kept, M removed`, plus `, K unmatched` when fingerprints in the file matched nothing, and `, P allowlisted but blocked (<source>=<n>, ...)` when a built-in denylist or blocklist removed a named certificate, or when `--drop-p256-ca` (alias `--strict`) dropped a named P-256 CA |
| `--drop-p256-ca` | Drop CA certificates that use an ECDSA P-256 key, even when the allowlist names them. A leaf (site) certificate with a P-256 key is not dropped for this reason. Default is off. `--strict` is an alias |
| `--drop-rsa2048-ca` | Drop CA certificates that use an RSA-2048 key, even when the allowlist names them. A leaf (site) certificate with an RSA-2048 key is not dropped for this reason. Default is off. This is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. `--strict-keys` is an alias |
| `--count` | Print only the number of certificates removed or untrusted. With `--format json`, prints `{"count": N}` |
| `--format` | `table` (default) or `json`. `json` writes a pretty-printed dry-run plan, a compact real-run summary, or `{"count": N}` with `--count`. An unknown format is a usage error |
| `--check` | Plan like `--dry-run`, change nothing, and exit 3 when a real run would remove or untrust a certificate (exit 0 when nothing is pending). Needs no backup. Wins over `--dry-run`; honors `--format` and `--count`. See [Checking for pending changes](#checking-for-pending-changes) |
| `--backup` | Back up the store first, unless the newest backup of this store already has the same content hash (the `backup --if-changed` check). With no backup at all it always takes one. Backup messages go to stderr, so `--format json` output is unchanged. By default, stderr shows only the new backup path, or nothing when an existing backup is reused, apart from warnings such as when the store cannot be hashed; `-v` prints the full backup messages. With `--dry-run` nothing is written, stderr reports a backup that would be taken as `dry-run: would back up the <store> store first`, and the missing-backup refusal is skipped, since the real run would take the backup first. Without `--backup` the prior-backup rule is unchanged |
| `--verify-hosts <hosts>` | After a real `allowlist` run, check each comma-separated host (`host`, `host:port`, or an IPv6 literal; default port 443) with a TLS handshake that trusts only the updated store's trusted certificates. Requires `--backup`. v1 supports the Linux platform store, `certifi`, `openssl`, `ssl`, `java`, and `freebsd`; other stores are a usage error (exit 2). If any host fails certificate verification, the failing hosts are listed, the store is restored from the backup `--backup` took or reused, and the exit status is 4. If that restore fails, the exit status is 1 and the error names the backup to restore manually. Automatic rollback never honors `--force`: for `certifi`, `openssl`, and `java`, a rollback into a different bundle or keystore than the backup was taken from is refused. Hosts that cannot be reached (DNS, refused connection, timeout) are reported as warnings and do not roll back. With `--dry-run` or `--check` it prints `would verify N hosts` and dials nothing |
| `--verify-file <path>` | Like `--verify-hosts`, reading one host per line from a file. Blank lines and lines starting with `#` are skipped. Hosts from both flags are combined and duplicates dropped |
| `--force` | Allow an NSS allowlist when the latest backup was taken from a different directory and this directory has no backup of its own |
| `-v`, `--verbose` | With `--dry-run`, print kept and removed certificates in one ACTION SUBJECT SHA256 REASON table instead of the Kept table, with the reason for each removed certificate in REASON (`not in allowlist`, `blocklist:mozilla`, `deny`, and `p256-ca` or `rsa2048-ca` only when `--drop-p256-ca` or `--drop-rsa2048-ca` is set), and list unmatched fingerprints under `Unmatched allowlist entries:`. A real run lists unmatched fingerprints the same way. No effect with `--count` or `--format json` |

Example YAML:

```yaml
fingerprints:
  - "050cf9fa95e40e9bddedaeda6961f6168c1279c4660172479cdd51ab03cea62c"
countries:
  - "US"
  - "JP"
```

Each fingerprint must be 64 hex digits after colons, spaces, and case are ignored. A typo or a SHA-1 value is an error (`<file>: fingerprints[N] "<value>": want 64 hex digits (SHA-256)`; 40 hex digits add `; looks like SHA-1`), not an unmatched entry.

## gen-allowlist

Build an allowlist from hostnames, platform presets, browser history, and/or a URL list file. When generation runs, the default platform preset for this OS is included unless you pass `--no-presets` or an explicit `--presets` list. Target another OS with `--presets linux` (or `darwin` / `windows`). Apply the result with `trustprune allowlist --file …` (optionally `--app openssl --bundle` for a PEM bundle). To write a PEM bundle, Java truststore, or unsigned Apple configuration profile from a store and leave that store unchanged, use [`trustprune create`](#create). Generation verifies chains against the system trust store, not roots from a target PEM bundle; CAs present only in that bundle are not discovered. For an end-to-end example with `--hosts` and a copy of a PEM bundle, see [A limited PEM bundle for a few hostnames](https://trustprune.com/2026/11/11/limited-pem-bundle-few-hostnames.html).

The summary table uses headers `CA`, `SHA256-FINGERPRINT`, `COUNT`, and `EXAMPLE-DNS-NAMES`, with two-space column gaps, so a CA name that contains spaces stays in the CA column. The fingerprint column shows the first 16 characters; `-v` prints the full fingerprint. JSON allowlists use a lowercase `fingerprints` key. Files with the older `"Fingerprints"` key are still read. YAML uses `fingerprints` as well.

```bash
trustprune gen-allowlist --out allowlist.yaml --hosts example.com,api.example.com
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --presets linux
trustprune gen-allowlist --out allowlist.yaml --presets linux
trustprune gen-allowlist --out allowlist.yaml --from firefox
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets
trustprune gen-allowlist --out allowlist.yaml --from browsers
trustprune gen-allowlist --out allowlist.yaml --from chrome,firefox
trustprune gen-allowlist --out allowlist.yaml --file urls.txt
trustprune gen-allowlist --out allowlist.yaml --hosts example.com -v
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets --stats
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --drop-p256-ca
trustprune gen-allowlist --out allowlist.yaml --hosts example.com --drop-rsa2048-ca
```

| Flag | Meaning |
|------|---------|
| `--out <path>` | **Required.** Where to write the allowlist. The extension picks the format: `.json` writes JSON, `.yaml` or `.yml` writes YAML |
| `--hosts <hosts>` | Comma-separated hostnames or https URLs to include (`example.com` becomes `https://example.com`) |
| `--presets <names>` | Comma-separated preset names to include (default: this OS platform preset). Names: `apple`, `apt`, `darwin`, `linux`, `macos`, `macos-update`, `windows`, `windows-update` |
| `--no-presets` | Do not include the default platform preset |
| `--from <types>` | Comma-separated sources: `browser` / `browsers` (every browser listed here), `chrome`, `chrome-beta`, `chromium`, `brave`, `edge`, `vivaldi`, `arc`, `opera`, `firefox`, `safari`, `file`. `gen-allowlist --help` lists the same names |
| `--file <path>` | Newline- or comma-delimited URLs (plain text or gzip CSV-style “top N” lists) |
| `-v`, `--verbose` | Show full fingerprints in the summary table. The default prints the first 16 characters |
| `--drop-p256-ca` | Omit CA certificates that use an ECDSA P-256 key from the generated file and print a `NOTE:` for each one. A leaf (site) certificate with a P-256 key is not omitted for this reason. Default is off. `--strict` is an alias |
| `--drop-rsa2048-ca` | Omit CA certificates that use an RSA-2048 key from the generated file and print a `NOTE:` for each one. A leaf (site) certificate with an RSA-2048 key is not omitted for this reason. Default is off. This is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. `--strict-keys` is an alias |
| `--stats` | Print connection and timing stats to stderr after hosts are dialed. The summary table is unchanged. The block lists URLs read, unique hosts, TLS attempts, successes, and failures (failed hosts, at most 20), hosts answered from a CA already recorded for that name, total and average DNS and connect+TLS times, unique roots, and wall time. Omitted when `--stats` is not set |

Chrome, Chromium, Brave, Edge, Vivaldi, Arc, and Opera history is read from the `History` file in every profile (`Default`, `Profile 1`, and so on) under the browser's data directory. Opera keeps `History` in the data directory itself. The browser keeps that file locked while it runs, so the file is copied to a temporary directory, the copy is read, and the copy is removed. The original is never opened for writing. A profile that is locked, empty, corrupt, or missing is skipped, and `DEBUG=1` prints which one. Only the last 90 days are used. Visits that the browser has not yet written to `History` are not seen.

When `--from` finds no URLs, the error says what was checked. If no History file exists, it lists the paths searched. If History files were read but every URL is older than 90 days, it names the files read and how many URLs the cutoff dropped, counting entries with no recorded visit as dropped.

Safari history is read from `~/Library/Safari/History.db` (macOS only). An address counts when its newest visit in the `history_visits` table is inside the same 90 days. An address with no recorded visit is skipped.

| Browser | macOS (`~/Library/Application Support/`) | Linux (`$XDG_CONFIG_HOME`, default `~/.config/`) | Windows |
|---------|------------------------------------------|---------------------------------------------------|---------|
| Chrome | `Google/Chrome` | `google-chrome` | `%LOCALAPPDATA%\Google\Chrome\User Data` |
| Chrome Beta | `Google/Chrome Beta` | `google-chrome-beta` | `%LOCALAPPDATA%\Google\Chrome Beta\User Data` |
| Chromium | `Chromium` | `chromium`, and the snap and Flatpak copies | `%LOCALAPPDATA%\Chromium\User Data` |
| Brave | `BraveSoftware/Brave-Browser` | `BraveSoftware/Brave-Browser`, and the snap and Flatpak copies | `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` |
| Edge | `Microsoft Edge` | `microsoft-edge` | `%LOCALAPPDATA%\Microsoft\Edge\User Data` |
| Vivaldi | `Vivaldi` | `vivaldi`, and the Flatpak copy | `%LOCALAPPDATA%\Vivaldi\User Data` |
| Arc | `Arc/User Data` | not available | `%LOCALAPPDATA%\Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data` |
| Opera | `com.operasoftware.Opera`, `com.operasoftware.OperaGX` | `opera`, and the Flatpak copy | `%APPDATA%\Opera Software\Opera Stable`, `Opera GX Stable` |

When a host cannot be read, `gen-allowlist` prints one line on stderr, `skip <host>: <reason>`, and leaves it out of the allowlist. Every kind of skipped host gets the same line, including a name that does not resolve (`name does not resolve`), a refused connection or timeout (`connection refused`, `connection timed out`, or `name lookup timed out`, which counts as unreachable, not as a name that does not exist), a certificate that does not verify against the trust store used for the scan, for example one from a private root (`certificate issuer <name> is not in the trust store`) or one with no subject alternative names (`certificate has no subject alternative names, only a Common Name`), a server whose chain does not end in a root of that trust store (`certificate chain does not verify: <error>`), and any other TLS error. The skipped host is named as given, so an entry with a port, such as `example.com:8443`, prints with that port. `DEBUG=1` is not needed. After the scan, a `skipped N hosts: does not resolve 2, unreachable 1, ...` line gives the counts by reason, and when no CA is found at all the same counts end the final error. `--stats` adds a `failed by reason:` line when at least one host failed.

Without `--out`, `gen-allowlist` prints `ERROR: required flag --out not set` and exits with status 2. With `--out` but none of `--from`, `--file`, `--hosts`, or `--presets`, it prints usage and exits 0. `--stats` alone does not count as a source. `--presets` and `--no-presets` together are a usage error (exit 2). An unknown `--from` value, including a typo next to a valid source, is a usage error (exit 2) that lists the valid sources and writes no allowlist.

## create

Write the trusted certificates that match an allowlist. The platform store is the default. `--app` selects an application store. `--store` overrides java, certifi, and poppler. `--bundle` with `--app openssl` reads that PEM. The command only reads that store: it does not add, remove, back up, or restore. Guide-only apps return their existing guide error and write nothing.

`--file` is the allowlist (YAML or JSON), a local path or an https URL, the same allowlist `allowlist --file` reads. `--sha256` is optional and is the SHA-256 of those file bytes (64 hex digits, or `sha256sum` output). It is checked before the allowlist is parsed. A mismatch is `<source>: sha256 mismatch: want <expected> got <actual>` (the allowlist path or the redacted URL). `--signature` is an optional detached minisign signature of those bytes (a local path or an https URL) and requires `--pubkey`, a local minisign public key file or the key itself (not a URL). Both are checked before the allowlist is parsed. Matching uses that file's fingerprints and countries, including the built-in denylist and the Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists, so a denied certificate is left out even when the file names it. `--format` accepts `pem` (the default), `jks`, `pkcs12`, or `mobileconfig`. Any other value is a usage error (exit 2) that names those formats. Omit `--out` with `pem` or `mobileconfig` to write to stdout. With `--out`, stdout stays empty and the file mode is `0644`. `jks` and `pkcs12` require `--out` (exit 2 if it is omitted). They write a Java truststore that contains exactly the matching certificates. `keytool` creates it (`JAVA_HOME/bin`, then `PATH`, then `~/.local/bin`). A missing `keytool` is an error (exit 1) and no file is written. Each alias is `sha256-` plus the certificate's SHA-256 fingerprint, so aliases are stable and unique. The truststore is written to a temp file in the destination directory and renamed into place. The source store is not modified.

`mobileconfig` writes an *unsigned* Apple configuration profile whose `com.apple.security.root` payloads are the matching certificates. The profile only *adds* those roots. It does not remove Apple's preinstalled iOS roots, does not sign the profile, and does not include private keys. After a successful write, stderr prints a one-line `NOTE: adds roots only; enable full trust after install.` A manual install still needs Settings > General > About > Certificate Trust Settings. See the [iOS research note](research/ios.md). There is no `--app ios` store.

The truststore password defaults to Java's `changeit`. Set `TRUSTPRUNE_JAVA_STOREPASS` to override it (trimmed; whitespace-only falls back to `changeit`). A custom password is passed to `keytool` with `-storepass:env`, not argv, and it is not logged. There is no password flag. `keytool` is non-interactive (`-noprompt`, no stdin) and each call has a timeout.

`--check` makes `create` a drift test for a generated bundle. It reads the store and the existing `--out` file, prints one line (`up to date`, `does not exist`, or `differs` with how many certificates would be added and removed), and never writes. It supports `--format pem` with `--out` only, because Java truststores and configuration profiles are not byte-stable and stdout has nothing to compare with.

An allowlist that matches no trusted certificate fails with exit 1 (`no certificates matched the allowlist; refusing to write an empty output`) and creates no output file. That matches `allowlist` refusing to leave a bundle empty. `--out` set to the store path, or to a file inside a directory store, is refused before any write.

```bash
trustprune create --file allowlist.yaml
trustprune create --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --out mozilla-roots.pem
trustprune create --file https://trustprune.com/downloads/allowlists/web.yaml --out web-roots.pem
trustprune create --file allowlist.yaml --out ca-bundle.pem
trustprune create --file allowlist.yaml --format pem --out ca-bundle.pem
trustprune create --file allowlist.yaml --format jks --out trusted.jks
trustprune create --file allowlist.yaml --format pkcs12 --out trusted.p12
trustprune create --file allowlist.yaml --format mobileconfig --out roots.mobileconfig
trustprune create --file allowlist.yaml --app java --out java-cas.pem
trustprune create --file allowlist.yaml --app certifi --store /path/to/cacert.pem --out kept.pem
trustprune create --file allowlist.yaml --app poppler --store /path/to/nssdb --out kept.pem
trustprune create --app openssl --file allowlist.yaml --bundle /path/to/ca-bundle.pem --out kept.pem
```

| Flag | Meaning |
|------|---------|
| `--file <path>` | **Required.** Local allowlist YAML or JSON, or an https URL |
| `--sha256 <hex>` | SHA-256 of the allowlist file bytes (64 hex digits, any case, or `sha256sum` output). Checked before the allowlist is parsed. A mismatch is `<source>: sha256 mismatch: want <expected> got <actual>` (the allowlist path or the redacted URL). Requires `--file` |
| `--signature <url or path>` | Detached minisign signature of the allowlist file bytes, a local path or an https URL. Checked before the allowlist is parsed. Requires `--file` and `--pubkey` |
| `--pubkey <path or key>` | Minisign public key for `--signature`: a local file or the key itself, not a URL. Requires `--signature` |
| `--app <name>` | Read an application store. Omit it to read the platform store |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: read that keystore, `cacert.pem`, or NSS directory |
| `--bundle <path>` | With `--app openssl`: read that PEM CA bundle. The file is left unchanged |
| `--format <name>` | Output format: `pem` (default), `jks`, `pkcs12`, or `mobileconfig`. `jks` and `pkcs12` write a Java truststore through `keytool`. `mobileconfig` writes an unsigned Apple configuration profile that adds matching roots (it does not remove preinstalled iOS roots). Another name is a usage error (exit 2) |
| `--out <path>` | Write the PEM bundle, Java truststore, or unsigned configuration profile to this path (mode `0644`). Stdout stays empty. **Required** for `jks` and `pkcs12`. Omit it with `pem` or `mobileconfig` to write to stdout |
| `--check` | Write nothing. With `--format pem` and `--out`, compare the SHA-256 fingerprints of the certificates `create` would write with the ones in the existing file (order, comments, and duplicates are ignored). Exit 0 when they match, exit 3 when the file is missing, has no certificates, or differs. Other formats, or no `--out`, are a usage error (exit 2). An `--out` that cannot be read exits 1 |

## chain

Show the certificate chain for a local file or a URL. The selected store is only listed. Nothing is added, removed, or backed up.

`--file` is a PEM bundle or one DER certificate. Without `--url`, the leaf is chosen from that file (the certificate that does not sign another certificate in the file). `--url` is a host or `https` URL; a bare host is treated as `https`. Explicit `http://` is rejected. One positional argument replaces `--file` or `--url`. If it names an existing regular file, it is read like `--file`. Otherwise it is a host or URL, like `--url`. Combining that argument with `--file` or `--url` is a usage error (exit 2). More than one positional argument is a usage error. The leaf for a URL is the first certificate in the file or store that matches that host. `--url` implies `--remote`: it dials that host only when no local leaf is found. A positional URL still needs `--remote` to dial. The dial uses a 30 second timeout and does not treat the server as trusted.

The default table uses trusted, in-date certificates that are not on the offline Chromium, Mozilla, OneCRL, Apple, CCADB, or Microsoft disabled blocklists. Columns match `connect -v`: INDEX, SUBJECT, ISSUER, NOT-AFTER, SHA256, LABELS. SHA256 is the 16-character prefix. `-v` / `--verbose` prints the full 64-character SHA-256 in that table. JSON always uses the full fingerprint. SUBJECT is the display name only. LABELS is `-` when none apply. Several labels are joined with a comma and no spaces (`untrusted,expired`). The leaf is shown even when it is not in the store. On a `--remote` lookup, intermediates the server presents are included when they chain to a trusted root, and are not labeled `untrusted`. Other certificates outside the store, expired or not-yet-valid certificates, and blocklisted certificates are omitted unless `--untrusted`, `--expired`, or `--revoked` is set. `--all` is those three flags together. It does not enable `--remote`. Included certificates are labeled `untrusted`, `expired`, `not yet valid`, and/or `blocklisted`. A CA certificate with an ECDSA P-256 key is also labeled `p256-ca` on every shown row, including a default trusted chain, and a CA with an RSA-2048 key is labeled `rsa2048-ca`; a leaf is not labeled for either key policy. `--expired` includes a certificate whose `NotAfter` is in the past and a certificate whose `NotBefore` is in the future. `--revoked` matches the embedded Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists. It does not use OCSP or CRLs.

An incomplete chain prints a note and names the flags that would include a skipped issuer. That note is text only.

`--format json` prints one object. `chain` is leaf-first. Each certificate has `index`, `subject` (the display name), `issuer`, `not_after` (UTC RFC 3339), the full `sha256` fingerprint, and `labels` (`untrusted`, `expired`, `not yet valid`, `blocklisted`). `labels` is an empty array when none apply. `complete` is always present: `true` when the chain reaches a self-signed certificate, `false` when it does not. When the walk stopped because no issuer was found, `missing_issuer` is the issuer name of the last certificate included (the same string as that certificate's `issuer`). Cycle and too-long chains omit `missing_issuer`. `stopped_at` is the display name of the last certificate found. It is set whenever `complete` is false and omitted when `complete` is true. JSON has no `incomplete` field.

Exit status is 0 when the chain is complete and 1 when `complete` is false. The report goes to stdout and is not an `ERROR:` line. A file that cannot be read, a bad URL, and other failures exit 1 with `ERROR:` on stderr.

```bash
trustprune chain --file leaf.pem --app openssl --bundle /path/to/ca-bundle.pem
trustprune chain leaf.pem --app openssl --bundle /path/to/ca-bundle.pem
trustprune chain --file leaf.pem --app openssl --bundle /path/to/ca-bundle.pem -v
trustprune chain --file leaf.pem --untrusted
trustprune chain --file leaf.pem --expired
trustprune chain --file leaf.pem --revoked
trustprune chain --file leaf.pem --all
trustprune chain --url example.com
trustprune chain example.com --remote
trustprune chain --url https://example.com --untrusted
trustprune chain --url example.com --format json
trustprune chain --app java --store /path/to/cacerts --file leaf.pem
trustprune chain --app java --store /path/to/cacerts leaf.pem
```

```text
INDEX  SUBJECT       ISSUER      NOT-AFTER   SHA256    LABELS
0      leaf.example  ca.example  2027-06-01  <16 hex>  -
1      ca.example    ca.example  2027-06-01  <16 hex>  -
```

```json
{
  "chain": [
    {"index": 0, "subject": "leaf.example", "issuer": "ca.example", "not_after": "2027-06-01T00:00:00Z", "sha256": "<64 hex>", "labels": []},
    {"index": 1, "subject": "ca.example", "issuer": "ca.example", "not_after": "2027-06-01T00:00:00Z", "sha256": "<64 hex>", "labels": []}
  ],
  "complete": true
}
```

| Flag | Meaning |
|------|---------|
| `--file <path>` | Certificate file (PEM or DER) to show a chain for, instead of a positional path |
| `--url <url>` | Host or URL to show a chain for, instead of a positional URL. A bare host is treated as `https`. Implies `--remote`. A positional URL still needs `--remote` to dial |
| `--app <name>` | Use that application's store to decide which certificates are trusted |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: load that store instead of discovery |
| `--bundle <path>` | With `--app openssl`: read that PEM CA bundle. The file is left unchanged |
| `--untrusted` | Include certificates that are not in the trusted store |
| `--expired` | Include expired and not-yet-valid certificates |
| `--revoked` | Include certificates on the offline Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists (labeled `blocklisted`; no OCSP or CRL) |
| `--all` | Include untrusted, expired, not-yet-valid, and blocklisted certificates |
| `--remote` | Look up the TLS chain when no local chain is found (30s timeout). Implied by `--url` |
| `--format` | `text` (default) or `json`. An unknown name is a usage error (exit 2) whose message lists `json` and `text` |
| `-v`, `--verbose` | Print the full 64-character SHA-256 in the text table. The default table uses a 16-character prefix. JSON is unchanged |

## add

Add certificate(s) from a file into the platform or an app store.

```bash
trustprune add --file cert.pem
trustprune add --file cert.pem --app java
trustprune add --file cert.pem --app certifi --store /path/to/cacert.pem
trustprune add --file cert.pem --app java --store /path/to/cacerts
trustprune add --file cert.pem --app poppler --store /path/to/nssdb
trustprune add --file cert.pem --app openssl --bundle /path/to/ca-bundle.pem
```

| Flag | Meaning |
|------|---------|
| `--file <path>` | **Required.** Certificate file to import. `--store` alone is not a certificate path |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: import into that keystore, `cacert.pem`, or NSS directory |
| `--bundle <path>` | With `--app openssl`: import into that PEM CA bundle instead of the discovered store. `--store` is rejected for openssl |
| `--app <name>` | Target an application store |
| `--dry-run` | Print the plan without writing |

A certificate whose SHA-256 is already in an openssl or certifi PEM bundle, an `--app ssl` bundle, or an openssl cert directory is skipped. The command prints `already present` and does not append a second copy. `--dry-run` lists that certificate as `already present` instead of `would add`.

For openssl and certifi PEM bundles, `add` and `add --dry-run` return an error without changing a non-empty target that contains no PEM certificates. Empty files are allowed, as are bundles with comments and `TRUSTED CERTIFICATE` blocks.

On macOS, `add` installs into the login keychain with `security add-trusted-cert`. If that command fails, `add` exits 1 with an `ERROR:` that names the certificate and includes the command output. `--dry-run` still prints the plan and does not run `security`.

On FreeBSD 13, 14, and 15, `add` writes the certificate under `<localbase>/share/certs` (`.../trusted` on 15) and runs `certctl rehash`. It needs root and exits 1 with a `sudo trustprune add` hint without it. See [FreeBSD](platforms.md#freebsd).

## connect

Attempt an HTTPS connection using the platform store or an app store. Useful after allowlist or restore.

A bare host is accepted (`trustprune connect google.com` is `https://google.com`). An explicit `http://` URL is rejected.

```bash
trustprune connect google.com
trustprune connect https://example.com
trustprune connect -v https://example.com
trustprune connect --format json google.com
trustprune connect --app java https://example.com
trustprune connect --app java --store /path/to/cacerts https://example.com
trustprune connect --app certifi --store /path/to/venv/.../cacert.pem https://example.com
trustprune connect --app poppler --store /path/to/nssdb https://example.com
trustprune connect --app openssl --bundle /path/to/ca-bundle.pem https://example.com
trustprune connect --url https://example.com
```

Text output (the default) is one line:

```text
ok https://google.com tls1.3 root=<name> sha256=<16 hex> leaf-expires=<YYYY-MM-DD>
```

`sha256` is the first 16 hex characters of the root. `leaf-expires` is the leaf certificate's `NotAfter` in UTC (`YYYY-MM-DD`). `-v` prints the verified chain after that line (INDEX, SUBJECT, ISSUER, NOT-AFTER, SHA256, LABELS). LABELS is `-` when none apply. A CA certificate with an ECDSA P-256 key is labeled `p256-ca`, and a CA with an RSA-2048 key is labeled `rsa2048-ca`, including on a verified chain. The leaf is not labeled for either key policy. `--format json` prints one object and ignores `-v`:

```json
{
  "url": "https://google.com",
  "tls_version": "tls1.3",
  "verified": true,
  "root": {"subject": "<name>", "sha256": "<64 hex>"},
  "leaf": {"subject": "<leaf>", "not_after": "<RFC 3339 UTC>"},
  "chain": [
    {"subject": "<leaf>", "issuer": "<issuer>", "not_after": "<RFC 3339 UTC>", "sha256": "<64 hex>"}
  ]
}
```

`chain` is leaf-first and includes the trust anchor. JSON `sha256` values are the full fingerprint. `verified` is true after a successful handshake. `not_after` is UTC RFC 3339. Text `leaf-expires` and the table `NOT-AFTER` column stay `YYYY-MM-DD`.

A failure is still one short `ERROR:` line, and the exit status stays 1. `-v` also prints the chain the server presented when verification fails (unknown authority, an expired certificate, a hostname mismatch, and other certificate verification errors). The chain is taken from that failed handshake. If the error has no certificates, a second handshake may be tried; if that is also refused, `-v` prints only the `ERROR:` line. A refused connection or other dial error stays the short line only.

The presented chain is leaf first, taken from the server's TLS certificates. Columns match the success table: INDEX, SUBJECT, ISSUER, NOT-AFTER, SHA256, LABELS. SUBJECT is the display name only. A certificate whose SHA-256 is not in the selected store has `not in store` in LABELS. A CA certificate with an ECDSA P-256 key is also labeled `p256-ca`. LABELS is `-` when neither applies. The add hint is printed only when verification fails with an unknown authority. It names `trustprune add --file` and the full SHA-256 of the last missing certificate (closest to the root). If connect was run with `--app`, `--store`, or `--bundle`, the hint includes those flags so the CA is added to the same store. With `--app chrome` on macOS and Windows the store is the built-in Chrome Root Store, which cannot be changed, so the hint says that instead of suggesting `add`. `allowlist` only keeps or removes certificates already in the store; it does not add a missing CA. After the CA is in the store, include that SHA-256 under `fingerprints` in an allowlist file so a later allowlist run keeps it. An expired site certificate gets a short note that adding a root won't help. A certificate that is not yet valid gets a separate note and is not called expired. Other verification errors, such as a hostname mismatch, print the chain with no add hint and no expiry note.

```text
presented chain:
INDEX  SUBJECT       ISSUER      NOT-AFTER   SHA256    LABELS
0      leaf.example  ca.example  2030-01-01  <16 hex>  not in store
1      ca.example    ca.example  2031-03-04  <16 hex>  not in store
to add a missing CA, run: trustprune add --file <cert>
after it is in the store, include sha256 <64 hex> under fingerprints in an allowlist file so a later allowlist run keeps it
ERROR: https://untrusted.example: unknown authority
```

`--format json` on a verification failure prints one object before that `ERROR:` line. `verified` is false. `presented_chain` uses the same fields as `chain` (`subject`, `issuer`, `not_after`, full `sha256`) plus `in_store`. `-v` does not change the JSON. Success output does not include `presented_chain`.

```json
{
  "url": "https://untrusted.example",
  "tls_version": "tls1.3",
  "verified": false,
  "presented_chain": [
    {"subject": "leaf.example", "issuer": "ca.example", "not_after": "2030-01-01T00:00:00Z", "sha256": "<64 hex>", "in_store": false}
  ]
}
```

| Flag | Meaning |
|------|---------|
| `--app <name>` | Use that application's certificates for the TLS handshake |
| `--store <path>` | With `--app java`, `--app certifi`, or `--app poppler`: load that store instead of discovery (same override as `list` / `backup` / `restore`) |
| `--bundle <path>` | With `--app openssl`: verify against that PEM CA bundle instead of discovery. `--store` is rejected for openssl |
| `--url <url>` | URL or bare host to connect to, instead of the positional argument (e.g. `--url https://example.com`) |
| `-v`, `--verbose` | Print the verified chain after the one-line summary. On a verification failure, print the chain the server presented. Ignored with `--format json` |
| `--format` | `text` (default) or `json`. An unknown name is a usage error (exit 2) whose message lists `json` and `text` |

## diff

Compare two certificate files. The first path is the left side and the second path is the right side. There is no network access. Each file is decoded the same way as `list --file`: PEM, DER, an Apple configuration profile (`.mobileconfig`: unsigned XML or a signed CMS/PKCS#7 wrapper; the signature is not verified), Mozilla `certdata.txt`, or a gzip-compressed form of those (a `.gz` suffix or a gzip magic header). Comments around a PEM `CERTIFICATE` block are ignored, as are other PEM block types. DER is one certificate. A file with no certificate is an error.

When both files contain one certificate, diff prints the fields that differ. When either file contains more than one certificate, diff compares the bundles by SHA-256 fingerprint. A certificate only in the left file is removed. A certificate only in the right file is added. Duplicates inside one file count once.

```bash
trustprune diff old.pem new.pem
trustprune diff --format json old.pem new.der
trustprune diff backup.pem live.pem
```

Exit status is 0 when the certificates match and 1 when a field differs or a bundle certificate was added or removed. The report goes to stdout and is not an `ERROR:` line. A file that cannot be read, or that contains no certificate, exits 1 with `ERROR:` on stderr. The wrong number of paths, or an unknown `--format`, is a usage error (exit 2) on stderr.

Text (the default) for one certificate prints one line per differing field. Values are quoted. Identical certificates print `identical`.

```text
subject: "CN=Old" != "CN=New"
serial: "1" != "2"
key: "RSA-2048" != "RSA-1024"
sha256: "<64 hex>" != "<64 hex>"
```

JSON for one certificate is one object. `differences` lists only fields that differ, in the same order as text. `sha256` is the full fingerprint. An empty `differences` array means the certificates match. Single-certificate JSON has no `mode` field.

```json
{
  "identical": false,
  "left": "old.pem",
  "right": "new.pem",
  "differences": [
    {"field": "subject", "left": "CN=Old", "right": "CN=New"}
  ]
}
```

| Field | Meaning |
|-------|---------|
| `subject` | Full distinguished name of the subject |
| `issuer` | Full distinguished name of the issuer |
| `serial` | Decimal serial number |
| `validity` | `NotBefore` and `NotAfter` in UTC RFC3339, joined by ` .. ` |
| `key` | Public key type and size, such as `RSA-2048` |
| `sans` | DNS names, email addresses, IP addresses, and URIs, in that order |
| `sha256` | Hex SHA-256 fingerprint of the certificate |
| `signature_algorithm` | Signature algorithm name, such as `SHA256-RSA` |

Bundle text prints one line per changed certificate, then a summary. A certificate only in the left file starts with `-`. A certificate only in the right file starts with `+`. Each line is the full SHA-256 fingerprint, then the subject. Removed lines come first, then added lines. Each group is sorted by subject, then fingerprint. A group with no certificates is left out of the change lines. The summary is `removed N added N unchanged N` and still names all three counts. Identical bundles print `identical`, the same word one certificate uses.

```text
- <64 hex> Old CA
+ <64 hex> New CA
removed 1 added 1 unchanged 2
```

```text
identical
```

`-v` or `--verbose` prints the two paths before that bundle text. It does not change JSON. Single-certificate text does not print paths.

```text
left: backup.pem
right: live.pem
- <64 hex> Old CA
+ <64 hex> New CA
removed 1 added 1 unchanged 2
```

Bundle JSON sets `mode` to `bundle`. `removed` and `added` are arrays of `subject` and `sha256`, and they are empty arrays when nothing changed.

```json
{
  "identical": false,
  "left": "backup.pem",
  "right": "live.pem",
  "mode": "bundle",
  "removed": [
    {"subject": "Old CA", "sha256": "<64 hex>"}
  ],
  "added": [
    {"subject": "New CA", "sha256": "<64 hex>"}
  ],
  "unchanged": 2
}
```

| Flag | Meaning |
|------|---------|
| `--format` | `text` (default) or `json`. An unknown name is a usage error (exit 2) whose message lists `json` and `text` |
| `-v`, `--verbose` | Print `left:` and `right:` paths before bundle text. Ignored with `--format json`. Single-certificate text does not print paths |

## Updatable blocklist data

The denylist and blocklists are compiled into trustprune. `--blocklist-url` loads a signed blocklist data file that adds entries without waiting for a new release, for example when a CA is distrusted between releases.

```bash
trustprune --blocklist-url blocklist.json --blocklist-pubkey minisign.pub allowlist --file roots.yaml --backup
trustprune --blocklist-url https://example.com/blocklist.json --blocklist-pubkey minisign.pub list
trustprune --blocklist-url blocklist.json --blocklist-pubkey minisign.pub version -v
```

These flags are global: they are accepted on every command and before the subcommand.

- `--blocklist-url <path|https URL>` is the data file. A local path works offline. `http://` and any other scheme are rejected.
- `--blocklist-signature <path|https URL>` is the detached minisign signature. The default is `<blocklist-url>.minisig`; for a URL the suffix is added to the URL path, before any query.
- `--blocklist-pubkey <path|key>` is the minisign public key, a local file or the key itself, never a URL. It is required with `--blocklist-url`; without it the file cannot be verified and is not applied. Use the same kind of key you use for allowlist `--signature`/`--pubkey`.
- `--blocklist-stale-days <N>` sets the age limit for the staleness warning below (default 90).

`--blocklist-signature` or `--blocklist-pubkey` without `--blocklist-url` is a usage error (exit 2).

The file is JSON:

```json
{
  "version": 1,
  "date": "2026-12-20T00:00:00Z",
  "fingerprints": ["<certificate SHA-256>"],
  "spkis": ["<SubjectPublicKeyInfo SHA-256>"],
  "denied": [{"name": "Example Root", "fingerprint": "<certificate SHA-256>", "spki": "<SubjectPublicKeyInfo SHA-256>"}],
  "issuer_serials": [{"issuer": "<issuer DER hex>", "serial": "<serial INTEGER content hex>"}],
  "subject_spkis": [{"subject": "<subject DER hex>", "spki": "<SubjectPublicKeyInfo SHA-256>"}]
}
```

`fingerprints`, `spkis`, `issuer_serials`, and `subject_spkis` block matching certificates the same way the compiled-in blocklists do, and they are labeled `blocklist:external`. `denied` entries work like the built-in denylist (a match on the certificate or on its key) and are labeled `deny`.

An external file only adds entries. The compiled-in denylist and blocklists always stay in effect, so a signed file cannot remove a compiled-in distrust. Each run loads one file: entries from a file loaded by an earlier run, or from another file, are not kept. Use a file that lists every entry you need.

The signature is checked before the file is parsed. If the file or its signature cannot be read or fetched, the signature is missing or does not verify, no public key is given, or the file is malformed, trustprune prints one `WARNING:` line on stderr and uses only the compiled-in data. Unsigned or unverified data is never applied, and the command continues.

`version -v` (or `trustprune -v --version`) prints a second line with the active blocklist data date and where it came from:

```
blocklist data: 2026-10-21 (compiled-in)
blocklist data: 2026-12-20 (external blocklist.json)
```

The compiled-in date is the oldest data date among the compiled-in lists. With verified external data, the date is the newer of that date and the file's `date`.

With `--non-interactive` (or `TRUSTPRUNE_NONINTERACTIVE=1`), trustprune prints `WARNING: blocklist data dated <date> is <n> days old (older than <N> days)` on stderr when the active blocklist data is older than `--blocklist-stale-days` days (default 90). The warning does not change the exit code.

### Incident response

When a CA or certificate is distrusted before the next trustprune release:

1. Write a blocklist data file with the new entries and the current date. Use certificate SHA-256 fingerprints, and add the SubjectPublicKeyInfo SHA-256 under `denied` when a reissued certificate could reuse the key.
2. Sign the exact file bytes with minisign and publish the file and its `.minisig` signature, for example at a stable https URL.
3. Users run trustprune with `--blocklist-url <file or URL> --blocklist-pubkey <key>`. Offline users copy the file, its signature, and the public key and pass the local paths.
4. Check the result with `trustprune --blocklist-url ... --blocklist-pubkey ... version -v` and with `list`, which labels the affected certificates `blocklist:external` or `deny`. The `blocklist data:` line of `version -v` shows `(external ...)` when the verified file is active and `(compiled-in)` otherwise. Its date is the newer of the compiled-in date and the file's `date`, so it is not always the file's own date. A loader warning, `WARNING: blocklist data ... was not applied`, means the file was not applied and only compiled-in data is in use. A staleness warning (`WARNING: blocklist data dated ... is ... days old ...`) does not mean that: it can appear while verified external data is still active.
5. Include the same entries in the compiled-in lists in the next release.

On the eMudhra incident in October 2026, the compromised intermediates were added to the compiled-in denylist, which needed a new release before users could rely on it. With `--blocklist-url`, the same entries can ship as a signed data file as soon as they are known, and an older release applies them once the file verifies.

## version

```bash
trustprune version
trustprune --version
trustprune -V
```

Prints the tool version and Go runtime version. With `-v` / `--verbose` it adds a `blocklist data:` line with the active blocklist data date and source; see [Updatable blocklist data](#updatable-blocklist-data). `trustprune --version` is an alias of `trustprune version` and prints the same output. It is a root flag (`-version` and `-V` work the same way). Subcommands do not accept it (`trustprune list --version` is an unknown flag, and `trustprune list -V` reports `unknown flag -V`). `-v` is not a version alias; `-v`/`--verbose` is verbose on every command and before the subcommand (`trustprune -v list …`).

## Debugging

Environment variables (not CLI flags):

| Variable | Effect |
|----------|--------|
| `DEBUG=1` | Debug logging (`GODEBUG=x509roots=1` also enables Go root debugging) |
| `TRACE=<path>` | Write a binary execution trace to `<path>` |

[← Home](index.md)
