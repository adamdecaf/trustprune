---
layout: default
title: Which stores still trust a distrusted CA?
description: "Find which system and application certificate stores still contain a distrusted CA, then update, back up, change, and verify each one."
parent: Guides
nav_label: "After a CA distrust"
nav_order: 1
---

# Which certificate stores still trust a CA after browsers or Apple distrust it?
{: .no_toc }

Your operating system, browsers, Java, and Python packages can each keep their own roots, and a distrust in one of them does not automatically change the others.

1. **Update** the operating system, browsers, and applications first.
2. **Audit** each store by comparing the CA's full SHA-256 fingerprint.
3. **Change** only the stores that still need a change, after taking a backup.
4. **Verify** each store again, and repeat the check after later updates.

## Example: the October 2026 eMudhra incident

In October 2026, the private keys of eight intermediate CAs operated by eMudhra were compromised. According to [Apple Support](https://support.apple.com/en-us/149555) (9 November 2026), Apple automatically blocked the affected TLS certificates in Safari, Mail, and apps using Apple's frameworks. Some command-line tools on Mac read a separate file, `/etc/ssl/cert.pem`, and needed a macOS update to reject the same certificates. Apple also notes that some apps and tools ship their own root lists.

Search for the certificates involved, including any alternate root. The compromised TLS intermediates had certificates chaining to **emSign ECC Root CA - G3** and cross-certificates chaining to **AAA Certificate Services**. Checking for only one of those roots would miss the other path.

| Root CA | SHA-256 fingerprint |
|---------|---------------------|
| emSign ECC Root CA - G3 | `86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B` |
| AAA Certificate Services | `D7A7A0FB5D7E2731D771E9484EBCDEF71D5F0C3E0A2948782BC83EE0EA699EF4` |

Removing a whole root also affects websites that use that root through certificates that were not compromised. Apple describes removing AAA Certificate Services from the PEM file as optional for that reason.

## 1. Update the operating system and applications

Install the vendor's fix before editing a trust store manually. Update the operating system and browsers, and check the developers of applications that bundle their own certificates. For Python, also update certifi in each virtual environment you use. Apple's macOS fixes for this incident are in macOS 27.2.1, 26.7.3, and 15.8.3.

## 2. Audit each certificate store

[Install trustprune](install.md), then find the application stores it knows about:

```bash
trustprune apps
```

`apps` is read-only. It lists supported application stores and whether each was found. Some applications, and some virtual environments, keep additional copies that automatic detection doesn't select. Scan the directory where the application or environment is installed:

```bash
trustprune discover /path/to/application
```

`discover` walks that directory and reports CA bundles and trust stores by recognized file names, such as `cacert.pem`, `cacerts`, and `cert9.db`. It is read-only, makes no network calls, and runs no external programs. It skips unreadable files and directories, and it won't find a bundle with an unrecognized name.

List each store you use. Without `--app`, trustprune lists the platform store. `-v` shows the full SHA-256 fingerprint and the store path:

```bash
trustprune list -v
trustprune list --app firefox -v
trustprune list --app chrome -v
trustprune list --app java -v
trustprune list --app certifi -v
```

Run the application commands for the stores `apps` found. On macOS, also list the PEM bundle used by command-line tools:

```bash
trustprune list --app ssl -v
```

For an additional copy found by `discover`, choose how to read it based on its type:

```bash
trustprune list --app java --store /path/to/cacerts -v
trustprune list --app certifi --store /path/to/venv/lib/python3/site-packages/certifi/cacert.pem -v
trustprune list --file /path/to/ca-bundle.pem -v
```

To check the two roots from the example exactly, use [`jq`](https://jqlang.org/):

```bash
trustprune list --app certifi --format json | jq -r '
  ["86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
   "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4"] as $targets
  | .[] | select(.sha256 as $fp | $targets | index($fp))
  | [.sha256, .subject] | @tsv'
```

Replace `--app certifi` with another store, or omit it to check the platform store. Each matching certificate is printed. Read any errors before treating an empty result as a clean store: if listing fails, that store hasn't been checked.

The `LABELS` column can also show `deny`, `distrusted`, or a `blocklist:` entry from trustprune's built-in data. A listed certificate is evidence that the certificate is present in that store. The listing alone doesn't reproduce every trust decision the application makes, including constraints on when a certificate was issued.

## 3. Change the stores that still need it

An allowlist names the certificates to **keep**. Build one for the specific store, and check [Allowlists](allowlists.md) first. For a walkthrough that disables one root on Linux, see [How to distrust a root CA on Linux](https://trustprune.com/2026/12/02/how-to-distrust-a-root-ca-on-linux-debian-ubuntu-rhel-arch.html).

> **Warning:** When you apply a trustprune `allowlist` to a store that supports it, the result can remove or distrust many more than one certificate, even if your allowlist names every other certificate. trustprune also removes or distrusts certificates on its [built-in blocklists](allowlists.md#blocklisted-certificates) and denylist. In that store's `allowlist --dry-run` summary, the **allowlisted but blocked** count shows how many certificates named in your allowlist would be removed or distrusted because they are blocked. The count is omitted if there are none.

For example, with `keep.json` prepared for a particular certifi bundle:

```bash
trustprune backup --app certifi --store /path/to/cacert.pem
trustprune allowlist --app certifi --store /path/to/cacert.pem --file keep.json --dry-run -v
```

Review every certificate the preview would remove before applying the change:

```bash
trustprune allowlist --app certifi --store /path/to/cacert.pem --file keep.json
```

Changing one store doesn't change the others. Repeat the backup and preview for each store, and record the backup path that each `backup` command prints. To undo a change, pass that path to `trustprune restore`; see [Backup and restore](backup-restore.md).

## 4. Verify

List each store again and repeat the fingerprint check. Restart the affected applications, then test the sites and services you depend on.

## Limits

- **Windows platform store:** trustprune can only list it. `add`, `allowlist`, `backup`, and `restore` fail for the Windows platform store.
- **macOS:** trustprune lists the system roots but doesn't rewrite the SIP-protected system root keychain. `--app ssl` is the separate `/etc/ssl/cert.pem` bundle.
- **Chrome on macOS and Windows:** `--app chrome` lists a read-only snapshot of the Chrome Root Store bundled with trustprune. Your installed Chrome may use a different set.
- **Other applications and profiles:** Firefox listing uses one detected profile. Applications without a supported store, such as Node.js, need a separate check; see [Node.js trust stores](nodejs.md) and [Platforms](platforms.md).
- **Updates can restore roots:** an operating-system or package update can replace a bundle with the vendor's copy. List the stores again after updates.

## Related

- [How to distrust a root CA in Python's certifi bundle](python-certifi-distrust-ca.md)
- [How to distrust a root CA in Java's cacerts](java-cacerts-distrust-ca.md)
- [Why Safari blocked that CA but git and curl still trust it](https://trustprune.com/2026/12/02/why-safari-blocked-that-ca-but-git-and-curl-still-trust-it.html)
- [A limited PEM bundle for a few hostnames](https://trustprune.com/2026/11/11/limited-pem-bundle-few-hostnames.html)
