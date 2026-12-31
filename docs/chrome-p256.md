---
layout: default
title: Chrome P-256 2027 readiness
description: "Get ready for Chrome's 15 March 2027 P-256 CA distrust: what the policy covers, how to audit trust stores and presented chains with trustprune, and how to get help."
permalink: /chrome-p256-2027
redirect_from:
  - /chrome-p256-2027/
parent: Guides
nav_label: "Chrome P-256"
nav_order: 5
---

# Chrome's 15 March 2027 P-256 CA distrust: readiness guide
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

## What changes

Starting at 00:00 UTC on 15 March 2027, Chrome 164 and later will reject a TLS server certificate that chains to a root in the Chrome Root Store if any CA certificate in that chain has an ECDSA P-256 key. That includes roots, intermediates, and cross-certificates. A leaf (site) certificate with a P-256 key is fine, as long as no CA above it uses P-256. After that date, Chrome will show a full-page interstitial instead of the site.

Replacement CA keys should be P-384, or RSA with a modulus of at least 3072 bits. This is a Chrome policy; other root programs and system stores may not make the same change on the same date.

For the announcement, the affected roots, and sources, see [Chrome will stop trusting P-256 CA keys on 15 March 2027](/2026/12/04/chrome-p256-ca-keys.html).

## Why teams should look now

- **Chains matter, not just roots.** A public inventory lists 332 CA certificates that use ECDSA P-256: 3 roots and 329 intermediates. A site can chain to an RSA or P-384 root and still include a P-256 intermediate or cross-certificate, which Chrome's policy also rejects.
- **The three P-256 roots are widely shipped.** Amazon Root CA 3, GlobalSign ECC Root CA - R4, and e-Szigno Root CA 2017 are in trustprune's Mozilla included-root baseline and in the embedded Chrome Root Store version 45 snapshot.
- **Short-lived certificates are not a free pass.** A certificate that expires before the deadline can still break later if the next issuance stays on a P-256 CA.

## Audit today with trustprune

Install the current release, v1.2.0; see [Install](/install.html). Listing and inspecting do not change a store.

```bash
# See which CAs a store trusts
trustprune list
trustprune list --app java

# Inspect a site's certificate and verified chain
trustprune connect -v https://example.com
trustprune chain --remote https://example.com

# Retrieve the certificates the server presents
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null
```

On success, plain `trustprune connect` prints only a one-line summary. `connect -v` also prints the verified chain.

`chain --remote` looks up the server's TLS chain only when no local chain is found. In v1.1.0 and on `master`, if the selected store holds a certificate whose name matches the host, `chain` builds the chain from that local certificate instead of contacting the server. A stale local chain can therefore hide a P-256 CA in the chain the server currently presents. To see what the server presents, use `openssl s_client -showcerts` as above.

On macOS and Windows, `list --app chrome` reads the built-in Chrome Root Store snapshot, not the operating system's store. That store is list-only.

v1.1.0 does not label P-256 CA keys, so check the key type of every CA certificate in a presented chain, not just the root. For example, write each CA certificate to a PEM file and run `openssl x509 -in ca.pem -text -noout`, then look for `ASN1 OID: prime256v1` or `NIST CURVE: P-256` on a certificate with `CA:TRUE`.

Do not strip Amazon Root CA 3, GlobalSign ECC Root CA - R4, or e-Szigno Root CA 2017 from a store just because of this policy. Chrome still trusts them today, and removing a root can break TLS to sites that still use it. If you do change a store, [back up first](/backup-restore.html), and remember that a change in one store does not update the others.

## Newer features on `master`

The features below are included in the current release, v1.2.0.

- `list` and `chain` label a CA certificate that uses an ECDSA P-256 key as `p256-ca`, so affected CAs show up without checking key types by hand. `connect -v` shows the same label in the verified chain it prints after the summary; plain `connect` prints only the summary on success and does not show `p256-ca`.
- `allowlist --drop-p256-ca` (alias `--strict`) drops CA certificates that use an ECDSA P-256 key, even when the allowlist names them. The default is off. See [allowlist command](/usage-allowlist.html#allowlist).
- `allowlist --check` previews what an allowlist would remove or distrust without changing the store and does not need a backup.
- `allowlist --backup` takes a backup before changing a store, and `restore` rolls it back.
- `allowlist --verify-hosts` (with `--backup`) checks hosts against the updated store after the change and rolls back automatically if a host fails certificate verification. It supports the Linux platform store, `certifi`, `openssl`, `ssl`, `java`, and `freebsd`; other stores, such as Firefox and the macOS platform store, are a usage error (exit 2). See [allowlist command](/usage-allowlist.html#allowlist).

## Get help

For help auditing trust stores, planning fleet rollouts, commercial support, or compliance evidence ahead of 15 March 2027, see [Commercial Support](/support) or email [support@trustprune.com](mailto:support@trustprune.com). Commercial support, advisory, and compliance inquiries are welcome now at that address.

For bugs and feature requests in the open source tool, use the [GitHub issue tracker](https://github.com/adamdecaf/trustprune/issues).
