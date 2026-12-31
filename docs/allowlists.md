---
layout: default
title: Allowlists
description: "Allowlist file format, hosted baseline downloads, gen-allowlist, and built-in denylist and blocklist behavior."
nav_order: 5
redirect_from:
  - /allowlists/
  - /whitelists/
---

# Allowlists
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

## Allowlisting

### Configuration

Allowlists represent an operation which disables certificate trust in a certificate store. The filters presented for an allowlist are:

- `fingerprints`: The SHA-256 fingerprint of a certificate (YAML and JSON). Matching ignores case, colons, and spaces, so an OpenSSL-style `AA:BB:...` value or uppercase hex is the same digest. An entry that is not 64 hex digits after that cleanup is an error: `<file>: fingerprints[N] "<value>": want 64 hex digits (SHA-256)`. If the compact form is 40 hex digits, the error adds `looks like SHA-1`.
- `Countries`: ISO 3166-1 two-letter country codes of certificates to keep. (e.g. `US` - United States and `JP` - Japan)
- `country-source`: Which country `countries` is matched against: `subject` (the default, also when the key is omitted or empty) matches the certificate Subject C, and `ccadb` matches the countries named in the root's CCADB Geographic Focus. The value ignores case and surrounding spaces. Any other value is an error: `country-source "<value>": want "ccadb" or "subject"`. With `ccadb`, a focus that names several countries (such as `USA, UK, Global`) matches any of them. A certificate that is not in the CCADB included-roots table, or whose focus names no country (such as `Global`), has no CCADB country, so `countries` does not match it; it can still be kept by fingerprint. Allowlists without `country-source` behave as before.

Allowlists are stored in yaml or json files. There is a basic structure to them which allows for multiple methods of allowlisting. The structure looks like:

```yaml
# Optional array of SHA256 certificate fingerprints
fingerprints:
 - "050cf9fa95e40e9bddedaeda6961f6168c1279c4660172479cdd51ab03cea62c"

# Optional array of ISO 3166-1 Country Codes
countries:
 - "US"
 - "JP"

# Optional: match countries against the certificate Subject C (subject, the default)
# or the countries named in the CCADB Geographic Focus (ccadb)
country-source: subject
```

```json
{
  "fingerprints": [
    "050cf9fa95e40e9bddedaeda6961f6168c1279c4660172479cdd51ab03cea62c"
  ],
  "Countries": [
    "GB"
  ]
}
```

Both YAML and JSON files that use the older `"Fingerprints"` key are still accepted, and the fingerprints under that key are matched. In JSON, when both `"fingerprints"` and `"Fingerprints"` are present, `"fingerprints"` is used. A YAML file that contains both keys is an error; keep only `fingerprints`. JSON accepts `Countries`, `countries`, and `country-source`, and matches those country keys without regard to case. In YAML, use `countries` and `country-source` in lowercase.

Any other key, such as the misspelled `fingerprint`, is an error: `<file>: unknown key "fingerprint" (keys: fingerprints, countries, country-source; legacy key: Fingerprints)`. Commands stop with this error before writing the trust store, creating a backup, or writing an output file.

To apply an allowlist against a platform:

```
$ trustprune allowlist --file wh.json
128 removed, 40 kept
```

On success, `allowlist` prints only that summary line. With `-v`, it prints `Allowlist completed successfully` first. The last line is how many certificates were removed or distrusted, and how many were kept. Counts depend on the store. Fingerprints in the file that matched no certificate add `, K unmatched` to that line. Certificates the allowlist named but a built-in denylist or blocklist still removed add `, P allowlisted but blocked (<source>=<n>, ...)`. `--drop-p256-ca` (alias `--strict`) also drops CA certificates that use an ECDSA P-256 key, even when the allowlist names them, and those add `, P allowlisted but blocked (...)` with `p256-ca=<n>`. A leaf (site) certificate with a P-256 key is not dropped for this reason. The default is off. `--drop-rsa2048-ca` (alias `--strict-keys`) does the same for CA certificates that use an RSA-2048 key (`rsa2048-ca`). That mode is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys. A leaf (site) certificate with an RSA-2048 key is not dropped for this reason. The default is off. `-v` / `--verbose` also lists unmatched fingerprints under `Unmatched allowlist entries:`. With `--dry-run -v` only, kept and removed certificates are printed in one ACTION SUBJECT SHA256 REASON table, with the reason for each removed certificate in REASON (`not in allowlist`, `blocklist:mozilla`, `deny`, and `p256-ca` or `rsa2048-ca` only when `--drop-p256-ca` or `--drop-rsa2048-ca` is set). `--count` prints only the removed count.

You can also apply an allowlist against an application's certificate store:

```
$ trustprune allowlist --file wh.json --app java
40 removed, 12 kept
```

`create` uses the same allowlist file to write a PEM bundle, a Java truststore (`--format jks` or `pkcs12`), or an unsigned Apple configuration profile (`--format mobileconfig`) and leaves the store unchanged. `--format` accepts `pem` (the default), `jks`, `pkcs12`, and `mobileconfig`. `jks` and `pkcs12` require `--out` and `keytool`. `mobileconfig` only adds roots; it does not remove preinstalled iOS roots. An allowlist that matches nothing fails and writes no file. Full flags: [usage](usage-list-create-chain.md#create).

```
$ trustprune create --file wh.json --out kept.pem
$ trustprune create --file wh.json --format jks --out trusted.jks
$ trustprune create --file wh.json --app java --out java-cas.pem
```

## Baseline allowlists

trustprune ships three starting baselines, all as SHA-256 fingerprints of Mozilla [certdata.txt](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/ckfw/builtins/certdata.txt) roots trusted for TLS server authentication. None of them is a signed hosted list. The web baseline is itself a site scan of observed roots. There is no hosted internet-wide third-party observed-scan baseline (Censys, Project Sonar, or similar); see [Observed-scan lists](#observed-scan-lists).

`--file` accepts these https URLs directly. `http://` and any other scheme are rejected. `--sha256` is optional and is the SHA-256 of the file bytes (64 hex digits, any case). It is checked before the allowlist is parsed. `curl` still saves a local copy.

`allowlist` still requires a prior backup. Applying any of these files still skips denylisted and blocklisted certificates. See [Blocklisted certificates](#blocklisted-certificates) and [Denylisted certificates](#denylisted-certificates).

### Mozilla included roots

The included-root baseline is every certdata.txt root trusted for server authentication, except roots on a built-in denylist or blocklist (those entries would never apply).

Download it from the docs site: <https://trustprune.com/downloads/allowlists/mozilla-included.yaml>

The same file is in the repo at `docs/downloads/allowlists/mozilla-included.yaml`. Regenerate with `make allowlists` (offline, from `testdata/certdata.txt.gz`).

```
$ trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --dry-run
$ trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml
$ trustprune create --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --out mozilla-roots.pem

$ curl -fsSL https://trustprune.com/downloads/allowlists/mozilla-included.yaml -o mozilla-included.yaml
$ trustprune allowlist --file mozilla-included.yaml --dry-run
```

### Web (top sites)

The web baseline is the subset of those Mozilla roots that actually anchored TLS chains of popular websites. The checked-in file was generated from a [Tranco](https://tranco-list.eu/) daily list (list ID, date window, sample size, success count, and per-root site counts are in the file header). It includes every Mozilla root that anchored at least one successful site in that sample, except roots on a built-in denylist or blocklist. It is a large sample, not a full top-1-million scan.

Download it from the docs site: <https://trustprune.com/downloads/allowlists/web.yaml>

The same file is in the repo at `docs/downloads/allowlists/web.yaml`.

```
$ trustprune allowlist --file https://trustprune.com/downloads/allowlists/web.yaml --dry-run
$ trustprune allowlist --file https://trustprune.com/downloads/allowlists/web.yaml
$ trustprune create --file https://trustprune.com/downloads/allowlists/web.yaml --out web-roots.pem

$ curl -fsSL https://trustprune.com/downloads/allowlists/web.yaml -o web.yaml
$ trustprune allowlist --file web.yaml --dry-run
```

Regenerate with `make web-allowlist LIST=/path/to/tranco.csv` after downloading a local Tranco CSV. `LIST` is required. That target dials the network and is not part of `make allowlists` or `make generate`. The scanner verifies each handshake only against the pinned `testdata/certdata.txt.gz` roots; fingerprints that are not in that set are never written. Each name is one TLS handshake, with no HTTP body. The generator writes a checkpoint next to the output file (or `CHECKPOINT=...`) every 1,000 hosts, and also flushes that checkpoint on SIGINT or SIGTERM. Re-run with `RESUME=1` to skip hosts already recorded; the finished file is the same as an uninterrupted scan of the same list. `N=0` does not cap the scan: it scans every name in the list file. For a complete top-1-million scan, use a top-million CSV with `N=0`, or a full Tranco CSV with `N=1000000`. A full daily Tranco list can hold several million names, so an uncapped (`N=0`) run over one takes longer and uses more traffic than a million-name scan. Set `RATE=<names per second>` to cap how fast new names are started (0, the default, is unlimited). For a complete top-1-million file use `make top1m-allowlist`, below. Default CI does not run a million-name scan. A 1,000-name sample at 16 workers finished in about 42 seconds and used about 10 KB per name; a million names is on the order of half a day and about 10 GB, and may take longer if more names in the tail time out. 16 workers is a conservative starting point on a residential connection.


### Top 1 million (explicit scan)

The top-1-million baseline is the same kind of file as the web baseline, generated from a complete [Tranco](https://tranco-list.eu/) top-1-million list instead of a sample. It is produced by an explicit make target, `make top1m-allowlist`, and the completed scan is published next to the other baselines as `top1m.yaml`. To regenerate it yourself, use the commands below.

The file header records the list name and ID, the list date and window, how many names were attempted (`Sites scanned`), how many TLS handshakes completed, and how many chains verified against the pinned Mozilla roots. Roots on a built-in denylist or blocklist are omitted, as in the other baselines.

This is still a scan of popular names. It is not a complete view of every CA in use: a root that only anchors sites outside the top million, or that only serves clients other than a default TLS client, will not appear. `allowlist` still requires a prior backup before you apply it, and applying it still skips denylisted and blocklisted certificates.

Download it from the docs site: <https://trustprune.com/downloads/allowlists/top1m.yaml>

The same file is in the repo at `docs/downloads/allowlists/top1m.yaml`.

```
$ trustprune allowlist --file https://trustprune.com/downloads/allowlists/top1m.yaml --dry-run
$ trustprune allowlist --file https://trustprune.com/downloads/allowlists/top1m.yaml
$ trustprune create --file https://trustprune.com/downloads/allowlists/top1m.yaml --out top1m-roots.pem

$ curl -fsSL https://trustprune.com/downloads/allowlists/top1m.yaml -o top1m.yaml
$ trustprune allowlist --file top1m.yaml --dry-run
```

Regenerate it with a local Tranco top-1-million CSV:

```
$ curl -fsSL https://tranco-list.eu/download/<id>/1000000 -o /tmp/tranco-1m.csv
$ make top1m-allowlist LIST=/tmp/tranco-1m.csv LIST_ID=<id> \
    LIST_URL=https://tranco-list.eu/download/<id>/1000000 \
    LIST_DATE='<date> (daily list, window <start> to <end>)'
```

`LIST`, `LIST_ID` and `LIST_DATE` are required, and the list must hold at least `TOP1M_N` (default 1,000,000) names, or the target stops before it dials anything. A longer list is capped at its first `TOP1M_N` names. A negative, non-numeric or out-of-range `TOP1M_RATE` is rejected before the scan starts. It is slow on purpose: `TOP1M_RATE` new names per second (default 10) and at most `TOP1M_WORKERS` handshakes in flight (default 32), one TLS handshake per name and no HTTP body. At the default rate a million names take about 28 hours, plus extra time for names that time out, and about 10 GB of traffic. The scan writes a checkpoint next to the output file (or `CHECKPOINT=...`) every 1,000 hosts and on SIGINT or SIGTERM. Re-run the same command with `RESUME=1` to continue; the finished file is the same as an uninterrupted run. A finished run removes the checkpoint.

Like `make web-allowlist`, this target dials the network and is never part of `make check`, `make test`, `make generate` or `make allowlists`. Default CI does not run it, and a test fails if one of those targets starts to depend on a scan.

### Observed-scan lists

trustprune does not ship a Censys-observed or other internet-wide scan baseline next to the three files above.

The original request pointed at the former [Censys certificate data](https://web.archive.org/web/20190823014019/https://censys.io/data) catalog and the old [scans.io Project Sonar SSL studies](https://web.archive.org/web/20180302162759/https://scans.io/study/sonar.ssl) (both archived). Those are not a public, redistributable source this project can use without a data agreement:

- Rapid7's Project Sonar SSL datasets, previously on scans.io and opendata.rapid7.com, are now [Sonar Data](https://opendata.rapid7.com/about/). Access is a commercial or vetted partnership. The published terms forbid bulk redistribution.
- [Censys research access](https://support.censys.io/en/articles/1316884-research-access-to-censys-data) requires an approved account. The [terms of service](https://censys.com/terms-of-service/) do not allow incorporating Censys Data into software or services distributed to third parties without a further agreement. A paid or private agreement is not required for this finding.

Public Certificate Transparency logs are a public record of issued certificates, but there is no compact, redistributable snapshot of roots observed in those logs that default CI or a documented offline make target can consume. Standing up a log miner and publishing a derived list would be a new project. The usage-based baseline path that is already tooled is a complete Tranco top-1-million scan (`make top1m-allowlist`), published as `top1m.yaml` ([Top 1 million (explicit scan)](#top-1-million-explicit-scan)).

An observed-scan list would not be a complete census of every CA in use. Applying any baseline still requires a prior backup.

## Generating allowlists

`trustprune` generates allowlists by dialing HTTPS hosts and recording the CAs that signed them. Sources can be a few hostnames (`--hosts`), named platform presets (`--presets`), browser history (`--from`), and/or a URL list file (`--file`).

`--out` is required. Without it, `gen-allowlist` prints `ERROR: required flag --out not set` and exits with status 2. With `--out` but none of `--from`, `--file`, `--hosts`, or `--presets`, it prints usage and exits 0 (the same for `--out --no-presets`). The `--out` extension picks the format: `.json` writes JSON; `.yaml` or `.yml` writes YAML.

While it writes the file, `gen-allowlist` prints a summary table with headers `CA`, `SHA256-FINGERPRINT`, `COUNT`, and `EXAMPLE-DNS-NAMES`. Columns are separated by two spaces, so a CA name that contains spaces stays in the CA column. The fingerprint column shows the first 16 characters. `-v` / `--verbose` prints each full fingerprint. At most three example DNS names are shown; `COUNT` is the full number of names.

CAs on the built-in denylist are left out of that table and out of the file. Each one prints `NOTE: skipping denylisted certificate ...` first. See [Denylisted certificates](#denylisted-certificates).

### Stats

`--stats` prints a block to stderr after hosts are dialed. The summary table on stdout stays the same. Without `--stats`, that block is not printed.

It is printed when generation dialed hosts, including when no CA could be recorded. It is not printed when generation stops before any dial, for example when no URLs were found.

The block reports:

- URLs read from the input, before duplicate hosts are collapsed, and how many unique hosts that was
- TLS connections attempted, succeeded, and failed
- hosts answered from a CA already recorded for that name, without a new connection (`reused hosts`)
- total and average DNS lookup time, and how many lookups that was
- total and average connect and TLS handshake time (from the start of the TCP dial through the handshake, including a dial that fails)
- unique roots matched
- total wall time, including writing the allowlist file

Failed hosts are listed on a last line, at most 20, with a count of any left out (`(+N more)`). That line is omitted when every dial succeeded. IP addresses do not add DNS time. An example block:

```
stats:
urls: 3
unique hosts: 2
tls attempted: 2
tls succeeded: 2
tls failed: 0
reused hosts: 0
dns: total 18ms, avg 9ms, lookups 2
connect+tls: total 140ms, avg 70ms, handshakes 2
roots: 1
wall: 160ms
```

```
$ trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets --stats
$ trustprune gen-allowlist --out allowlist.yaml --hosts example.com --drop-p256-ca
$ trustprune gen-allowlist --out allowlist.yaml --hosts example.com --drop-rsa2048-ca
```

The summary table is still printed on stdout. `--stats` only adds the block above on stderr.

### Platform presets

When generation actually runs, the default platform preset for this OS is merged in unless you pass `--no-presets` or an explicit `--presets` list:

- **darwin** (alias **macos**): Apple service hosts (`apple`) plus software-update hosts (`macos-update`)
- **linux**: Debian/Ubuntu apt HTTPS indexes, plus a couple of Fedora/Rocky package-index hosts (`apt`)
- **windows**: Microsoft update and download HTTPS hosts (`windows-update`)

OS time servers (for example `time.apple.com` and `time.windows.com`) speak NTP, not HTTPS, so they are not included. Generation only dials `https`.

To generate a Linux allowlist on a Mac (or any other OS), pass `--presets linux`. Unknown preset names are a usage error (exit 2).

```
$ trustprune gen-allowlist --out allowlist.yaml --presets linux
```

### Few hostnames

`--hosts` takes comma-separated hostnames or https URLs. Bare names become `https://` URLs. This is the easy path for a small server or a PEM bundle/store:

```
$ trustprune gen-allowlist --out allowlist.yaml --hosts example.com,api.example.com
$ trustprune gen-allowlist --out allowlist.yaml --hosts example.com --presets linux
$ trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets
```

Apply the result with the existing allowlist command. For a PEM bundle, pass `--app openssl --bundle`:

```
$ trustprune allowlist --file allowlist.yaml
$ trustprune allowlist --file allowlist.yaml --app openssl --bundle /path/to/ca-bundle.pem
```

Generation verifies chains against the system trust store, not against a PEM bundle you may later apply the allowlist to. CAs present only in that bundle are not discovered. `allowlist` still backs up the target store first.

For a walkthrough that applies a hostname allowlist to a copy of a PEM bundle and leaves the system store alone, see [A limited PEM bundle for a few hostnames](https://trustprune.com/2026/11/11/limited-pem-bundle-few-hostnames.html).

### Browser history

Either all browsers `--from browser` or a specific browser such as `--from chrome`, `--from brave`, or `--from firefox`. `gen-allowlist --help` lists every supported `--from` source, including `chrome-beta`, `chromium`, `edge`, `vivaldi`, `arc`, `opera`, and `safari`. An unknown `--from` value is a usage error (exit 2) that lists the valid sources and writes no allowlist.

```
$ trustprune gen-allowlist --from browser --out wh.yaml
CA             SHA256-FINGERPRINT  COUNT  EXAMPLE-DNS-NAMES
GeoTrust Inc.  ff856a2d251dcd88    13     plus.google.com, accounts.google.com, hangouts.google.com
...

$ trustprune gen-allowlist --from chrome --out wh.yaml
CA             SHA256-FINGERPRINT  COUNT  EXAMPLE-DNS-NAMES
GeoTrust Inc.  ff856a2d251dcd88    13     plus.google.com, accounts.google.com, hangouts.google.com
...

$ trustprune gen-allowlist --out allowlist.yaml --from firefox
```

### Blocklisted certificates

`trustprune` includes the [Chromium certificate blocklist](https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/blocklist/) to never allowlist certificates which are generally regarded by the industry as untrusted. Certificate PEM files in that directory are matched by the SHA-256 of the certificate DER, including leaf and intermediate certificates, not only roots. Standalone public-key files (`.key`) are matched by the SHA-256 of the SubjectPublicKeyInfo, so any certificate that uses one of those keys is blocked. Hashes are computed from the file bytes, never from the filename.

It also includes a Mozilla blocklist generated from [certdata.txt](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/security/nss/lib/ckfw/builtins/certdata.txt). That list matches the same way. It contains certificates marked `CKT_NSS_NOT_TRUSTED` for server authentication, and roots whose `CKA_NSS_SERVER_DISTRUST_AFTER` date has passed. The date is recorded on those entries. A root whose distrust-after date is still in the future is omitted until `make generate` runs again after that date.

It also includes [Mozilla OneCRL](https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records), the revocation list Firefox uses to block revoked intermediates. Issuer+serial records are matched by the certificate issuer DER and the serialNumber INTEGER content octets, the same comparison Firefox uses. subject+pubKeyHash records are matched as a pair: the certificate subject DER and the SHA-256 of the SubjectPublicKeyInfo must both match, the same comparison Firefox uses. Values come from the record bytes, never invented and never filled in from crt.sh or CCADB. Every published record is included, including those with `enabled` set to false: Firefox applies the published collection without filtering on that field, and CCADB-to-OneCRL additions are often published with `enabled` false. Expired entries that Mozilla has removed from the collection are not in the snapshot.

It also includes an Apple blocklist generated from the [Blocked Certificates](https://support.apple.com/en-us/103255) table on Apple's "CA certificates with additional constraints" page. That list matches certificate SHA-256 fingerprints. Certificates Apple only constrains, rather than blocks, are left out. HT204132 is the earlier Apple support article that described these lists.

It also includes fingerprints from the [CCADB Mozilla Removed CA Certificate Report](https://ccadb.my.salesforce-sites.com/mozilla/RemovedCACertificateReportCSVFormat) (listed from [CA/Removed Certificates](https://wiki.mozilla.org/CA/Removed_Certificates)). That list matches the report's SHA-256 Fingerprint column. The report has no structured removal-reason column. Every row is included except those whose Comments indicate the removal is only expiry or a voluntary / CA-requested withdrawal. Empty comments are kept. `make denylists` refreshes this list from the checked-in CSV.

It also includes fingerprints from the [CCADB Microsoft Included CA Certificate Report](https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV) (listed from [CCADB root store usage](https://www.ccadb.org/rootstores/usage)). That list matches roots whose Microsoft Status is `Disabled`, using the report's SHA-256 Fingerprint column. Roots still marked `Included` are skipped. `NotBefore` is Microsoft date-constrained distrust, not a full disable, and is omitted. This is the CCADB report, not the Windows CTL CAB files. `make denylists` refreshes this list from the checked-in CSV.

`make generate` refreshes the Chromium, Mozilla, Apple, and OneCRL lists, and the CCADB removed-CA and Microsoft disabled lists, from checked-in testdata. It does not download. The Chromium archive is `pkg/allowlist/testdata/chromium-ssl-blocklist.tar.gz`; its commit and date are recorded in `pkg/allowlist/blocklist.go`. The OneCRL snapshot is `pkg/allowlist/testdata/onecrl-records.json.gz`; its Remote Settings timestamp and date are recorded in `pkg/allowlist/onecrl_blocklist.go`. The Microsoft snapshot is `pkg/allowlist/testdata/microsoft-included-ca-certificates.csv`; its as-of date is recorded in `pkg/allowlist/microsoft_disabled_blocklist.go`.

There is currently no way to disable this behavior.

### Denylisted certificates

A smaller denylist is always applied as well, including when an allowlist names the certificate by fingerprint or by country. It covers roots and intermediates that were publicly distrusted: DigiNotar, CNNIC, WoSign, StartCom, Symantec legacy roots (GeoTrust, thawte, and VeriSign roots removed from Mozilla NSS), the compromised eMudhra G3 intermediates, DYMO Root CA (for localhost), and the Sennheiser HeadSetup roots. The entries are committed in `pkg/allowlist/denylist.go`.

Each entry has two SHA-256 values: the certificate itself, and the certificate's SubjectPublicKeyInfo. A later certificate that reuses a denylisted key is rejected even though its own fingerprint is new. `gen-allowlist` skips these CAs and prints a `NOTE:` line. They are not written to the allowlist file. There is no flag to turn this off.

`--drop-p256-ca` (alias `--strict`) also omits CA certificates that use an ECDSA P-256 key and prints a `NOTE:` for each one. A leaf (site) certificate with a P-256 key is not omitted for this reason. The default is off, so generated allowlists do not change until you opt in. This is ahead of Chrome's planned distrust of those CA keys at 00:00 UTC on 15 March 2027. See [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/).

`--drop-rsa2048-ca` (alias `--strict-keys`) omits CA certificates that use an RSA-2048 key and prints a `NOTE:` for each one. A leaf (site) certificate with an RSA-2048 key is not omitted for this reason. The default is off. This is a fire drill only; Chrome has not scheduled distrust of RSA-2048 CA keys.

The list is hand-curated. `go generate ./pkg/allowlist` prints how to refresh it and does not download anything. Recompute a fingerprint from the source named on that entry before adding it, and leave it out when you are not sure. Tests do not use the network.

### Files

`trustprune` can also generate allowlists from a given file. This could be a text file with a url on each line, or a comma separated file with urls in one column per row.

##### Plain text files

```
$ cat urls.txt
https://google.com
https://yahoo.com
https://bing.com

$ trustprune gen-allowlist --out wh.yaml --file urls.txt
CA                              SHA256-FINGERPRINT  COUNT  EXAMPLE-DNS-NAMES
DigiCert Inc, www.digicert.com  7431e5f4c3c1ce46    1      yahoo.com
Baltimore, CyberTrust           16af57a9f676b0ab    1      bing.com
GeoTrust Inc.                   ff856a2d251dcd88    1      google.com

$ cat wh.yaml
fingerprints:
    - 7431e5f4c3c1ce4690774f0b61e05440883ba9a01ed00ba6abd7806ed3b118cf
    - 16af57a9f676b0ab126095aa5ebadef22ab31119d644ac95cd4b93dbf3f26aeb
    - ff856a2d251dcd88d36656f450126798cfabaade40799c722de4d2b5db36a73a
```


##### CSV files

There are several services which offer "Top N Domains" lists, such as the [Tranco list](https://tranco-list.eu/). These are usually `rank,domain` CSV files. `gen-allowlist --file` reads that format directly and prefixes `https://` onto each domain. Keep only the top N rows you want to scan (for example with `head`). The file may also be gzip-compressed. One `https://` URL per line still works.

```
$ unzip -p tranco.zip | head -n 1000 > top-sites.csv
$ trustprune gen-allowlist --out wh.yaml --file top-sites.csv
CA                              SHA256-FINGERPRINT  COUNT  EXAMPLE-DNS-NAMES
DigiCert Inc, www.digicert.com  7431e5f4c3c1ce46    1      yahoo.com
Baltimore, CyberTrust           16af57a9f676b0ab    1      bing.com
GeoTrust Inc.                   ff856a2d251dcd88    1      google.com
...
```

## Go library

`github.com/adamdecaf/trustprune/pkg/certpool` returns an `*x509.CertPool` with an allowlist applied.

`New` starts from the trusted certificates in the system store, the same platform store `trustprune list` reads. `FromFile` reads a PEM bundle from a path and skips blocks that are not `CERTIFICATE`. An unreadable file, a `CERTIFICATE` block that fails to parse, or a file with no certificates returns an error. `FromCertificates` starts from a `[]*x509.Certificate` the caller already has. A certificate is kept only when `Allowlist.Matches` accepts it: SHA-256 fingerprint, country code, and the built-in Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists and denylist. See [Blocklisted certificates](#blocklisted-certificates) and [Denylisted certificates](#denylisted-certificates).

The system store is only read. `New` lists certificates and returns a new pool. `FromFile` reads only the path you pass. An allowlist that matches nothing yields an empty pool. Set that pool as `tls.Config.RootCAs` so verification uses the kept certificates.

```go
package main

import (
	"crypto/tls"
	"log"
	"net/http"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certpool"
)

func main() {
	al, err := allowlist.FromFile("allowlist.yaml")
	if err != nil {
		log.Fatal(err)
	}

	pool, err := certpool.New(al)
	if err != nil {
		log.Fatal(err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
	}
	resp, err := client.Get("https://example.com")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
}
```

The same filter for certificates you already hold:

```go
pool := certpool.FromCertificates(al, certs)
```

The same filter for a PEM bundle on disk:

```go
pool, err := certpool.FromFile(al, "roots.pem")
if err != nil {
	log.Fatal(err)
}
```
