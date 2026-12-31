---
layout: default
title: trustprune list, create, and chain commands
description: "Reference for trustprune list, create, and chain: show trusted certificates, write a CA bundle, and inspect a certificate chain from a file or URL."
parent: Usage
nav_order: 3
redirect_from:
  - /usage-list-create-chain/
---

# List, create, and chain commands
{: .no_toc }

See [Usage](usage.md) for global flags and other commands, and [Exit codes](usage.md#exit-codes) for exit statuses.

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
