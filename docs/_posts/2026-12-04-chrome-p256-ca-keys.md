---
layout: post
title: "Chrome will stop trusting P-256 CA keys on 15 March 2027"
description: "From 00:00 UTC on 15 March 2027, Chrome 164 and later will reject a site whose chain includes an ECDSA P-256 CA key. Three of those roots already ship in trustprune's Mozilla baseline and Chrome Root Store snapshot."
date: 2026-12-04
nav_exclude: true
---

On 3 December 2026 the Chrome Security Team [announced](https://blog.google/security/keeping-https-connections-safe-in-chrome/) that, as of 15 March 2027, Chrome intends to stop trusting certification authority (CA) keys that use ECDSA P-256 (secp256r1). Sites whose certificates chain to a P-256 CA will need a new certificate to stay trusted by default in Chrome. After that date, Chrome will show a full-page interstitial instead of the site.

The Chrome Root Program's note on the [CCADB public list](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) gives the enforcement time and scope: starting at **00:00:00 UTC on 15 March 2027**, Chrome 164 and later will reject a TLS server certificate that chains to a root in the Chrome Root Store if any CA certificate in that chain has an ECDSA P-256 key. That includes roots, intermediates, and cross-certificates. A leaf (site) certificate with a P-256 key is fine, as long as no CA above it uses P-256. Replacement CA keys should be P-384, or RSA with a modulus of at least 3072 bits, aligned with CNSA 1.0. No other key types or sizes are scheduled.

This is a Chrome policy. It is not in effect today, and it is not a promise that Safari, Firefox, or a system store will make the same change on the same date.

## Which CAs are affected

A public inventory posted with the discussion on Mozilla's dev-security-policy list lists 332 CA certificates that use ECDSA P-256: 3 roots and 329 intermediates. The file is [p256-cas.csv](https://groups.google.com/a/mozilla.org/group/dev-security-policy/attach/edcef07ed44af/p256-cas.csv?part=0.1).

The three roots in that inventory are already in trustprune's Mozilla included-root baseline and in the embedded [Chrome Root Store](https://trustprune.com/platforms.html#chrome-root-store-macos-and-windows) version 45 snapshot (95 roots). Their certificate SHA-256 fingerprints and key types, checked against those repo files, are:

| Name | Key | SHA-256 |
| --- | --- | --- |
| Amazon Root CA 3 | ECDSA P-256 | `18CE6CFE7BF14E60B2E347B8DFE868CB31D02EBB3ADA271569F50343B46DB3A4` |
| GlobalSign ECC Root CA - R4 | ECDSA P-256 | `B085D70B964F191A73E4AF0D54AE7A0E07AAFDAF9B71DD0862138AB7325A24A2` |
| e-Szigno Root CA 2017 | ECDSA P-256 | `BEB00B30839B9BC32C32E4447905950641F26421B15ED089198B518AE2EA1B99` |

The GlobalSign root's subject CN is `GlobalSign`; the distinctive name is the organizational unit `GlobalSign ECC Root CA - R4`.

Most of the 329 intermediates will never appear in a `list` of roots. They matter when you inspect a site's presented chain.

## What to do now

If you operate a website, check whether any CA certificate in the chain your server presents uses an ECDSA P-256 key. If it does, work with your CA or hosting provider to get and install a replacement from a chain that does not, before 15 March 2027. Google says it has already contacted the affected CA operators. A short-lived certificate that expires before the deadline can still break later if the next issuance stays on a P-256 CA.

trustprune can help you look, but it does not yet label P-256 CA keys. Install current trustprune (`v1.1.0`) if you want one CLI for this; see [Install](https://trustprune.com/install.html). Listing does not change a store.

```bash
trustprune list
trustprune connect https://example.com
trustprune chain --remote https://example.com
```

On macOS and Windows, `list --app chrome` reads the built-in Chrome Root Store snapshot, not the operating system's store. That store is list-only. On Linux, `--app chrome` is not that snapshot.

Comparing a presented chain's root fingerprint to the three roots above only finds some of the affected chains. A site can chain to an RSA or P-384 root and still include a P-256 intermediate or cross-certificate, which Chrome's policy also rejects. Inspect the key type of every CA certificate in the chain, not just the root. For example, write each CA certificate to a PEM file and run `openssl x509 -in ca.pem -text -noout`, then look for `ASN1 OID: prime256v1` or `NIST CURVE: P-256` on a certificate with `CA:TRUE`. A leaf (site) certificate with a P-256 key is fine.

Upcoming trustprune releases will add [NOTE labels](https://github.com/adamdecaf/trustprune/issues/590) on `list`, `chain`, and `connect` when a CA in the presented chain uses P-256, and a [`--strict` mode](https://github.com/adamdecaf/trustprune/issues/591) on `allowlist` and `gen-allowlist` that drops those CA certificates. An optional [fire drill for RSA-2048 CA keys](https://github.com/adamdecaf/trustprune/issues/592) is also planned; that is not something Chrome has scheduled.

Do not strip Amazon Root CA 3, GlobalSign ECC Root CA - R4, or e-Szigno Root CA 2017 from a store just because of this announcement. Chrome still trusts them today, and removing a root can break TLS to sites that still use it. If you do change a store, [back up first](https://trustprune.com/backup-restore.html), preview with `--dry-run`, and remember that a change in one store does not update the others. An operating-system or package update can also put vendor roots back.

## Further reading

- [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (3 December 2026)
- [Chrome Root Program note on the CCADB public list](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
- [p256-cas.csv](https://groups.google.com/a/mozilla.org/group/dev-security-policy/attach/edcef07ed44af/p256-cas.csv?part=0.1) (332 CA certificates)
- [Platforms](https://trustprune.com/platforms.html#chrome-root-store-macos-and-windows), including the Chrome Root Store snapshot
- [Allowlists](https://trustprune.com/allowlists.html) and the Mozilla included-root baseline

Changing CA trust stores can break TLS, cut off access and reduce security, so back up first and proceed at your own risk. trustprune is provided as is, with no warranty, under the GNU General Public License v3.0 (GPLv3), and its authors and contributors accept no liability.
