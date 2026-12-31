---
layout: default
title: trustprune gen-allowlist flags and examples
description: "Reference for trustprune gen-allowlist: generate a CA allowlist from hostnames, platform presets, browser history, or URL lists, with flags and examples."
parent: Usage
nav_order: 2
redirect_from:
  - /usage-gen-allowlist/
---

# gen-allowlist
{: .no_toc }

Build an allowlist from hostnames, platform presets, browser history, and/or a URL list file. When generation runs, the default platform preset for this OS is included unless you pass `--no-presets` or an explicit `--presets` list. Target another OS with `--presets linux` (or `darwin` / `windows`). Apply the result with `trustprune allowlist --file …` (optionally `--app openssl --bundle` for a PEM bundle). To write a PEM bundle, Java truststore, or unsigned Apple configuration profile from a store and leave that store unchanged, use [`trustprune create`](usage-list-create-chain.md#create). Generation verifies chains against the system trust store, not roots from a target PEM bundle; CAs present only in that bundle are not discovered. For an end-to-end example with `--hosts` and a copy of a PEM bundle, see [A limited PEM bundle for a few hostnames](https://trustprune.com/2026/11/11/limited-pem-bundle-few-hostnames.html).

The summary table uses headers `CA`, `SHA256-FINGERPRINT`, `COUNT`, and `EXAMPLE-DNS-NAMES`, with two-space column gaps, so a CA name that contains spaces stays in the CA column. The fingerprint column shows the first 16 characters; `-v` prints the full fingerprint. JSON allowlists use a lowercase `fingerprints` key. JSON and YAML files with the older `"Fingerprints"` key are still read. YAML uses `fingerprints` as well.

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

See [Allowlists](allowlists.md) for the allowlist file format and [allowlist](usage-allowlist.md#allowlist) to apply a generated allowlist. See [Usage](usage.md) for global flags and other commands, and [Exit codes](usage.md#exit-codes) for exit statuses.
