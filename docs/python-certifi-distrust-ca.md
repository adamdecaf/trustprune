---
layout: default
title: Remove a root CA from Python certifi
description: "Find the certifi CA bundle used by a Python environment, then update it, remove a root CA with a backup, or create a separate PEM bundle."
parent: Guides
nav_label: "Python certifi"
nav_order: 3
---

# How to distrust a root CA in Python's certifi bundle
{: .no_toc }

Some Python HTTP libraries verify TLS certificates against [certifi](https://github.com/certifi/python-certifi), a package that ships its own CA certificates. Update certifi in the environment that runs your application first. If you still need to remove a CA, use [trustprune](install.md) to back up that environment's bundle and preview the change.

## Which certificates does Python use?

The upstream certifi package provides a copy of Mozilla's root certificates and updates it through package releases. Updating the operating system's certificates therefore doesn't necessarily update certifi. Each virtual environment or container can have its own copy. Some Linux distributions patch certifi to point to the system CA bundle instead.

| Client | Default CA certificates |
|--------|-------------------------|
| Python standard library: [ssl.create_default_context()](https://docs.python.org/3/library/ssl.html#ssl.create_default_context), and [urllib.request](https://docs.python.org/3/library/urllib.request.html) by default | OpenSSL's default locations and, on Windows, the Windows certificate store. OpenSSL locations can be changed with `SSL_CERT_FILE` and `SSL_CERT_DIR`. |
| [Requests](https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification) | certifi, unless the call sets `verify` to a CA bundle or the environment sets `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE`. |
| [HTTPX](https://www.python-httpx.org/advanced/ssl/) | certifi by default. `SSL_CERT_FILE` and `SSL_CERT_DIR` can override it. |
| urllib3 used directly | Default certificates loaded by Python, unless you supply CA certificates or an SSL context. |

An application can also configure its own SSL context or use [truststore](https://truststore.readthedocs.io/) to verify certificates with the operating system's store. Changing certifi affects only the code that reads that certifi bundle.

## Find and update the right bundle

The examples use a virtual environment named `.venv` on Linux or macOS. Run the same interpreter that runs your application:

```bash
CERTIFI_BUNDLE=$(.venv/bin/python -c 'import certifi; print(certifi.where())')
ls -l "$CERTIFI_BUNDLE"
```

Continue only if this printed a path. If the file is a symbolic link, check where it points before changing anything. A distribution's certifi package may link to the operating system's certificates; in that case, follow your distribution's procedure or create a separate PEM bundle.

```bash
trustprune discover ./.venv
```

`trustprune discover` is read-only and finds additional CA bundles in the environment, including copies bundled with other packages.

Update certifi in the same environment:

```bash
.venv/bin/python -m pip install --upgrade certifi
```

If your project pins dependencies in a lock file, update certifi there instead and install the updated dependencies. Also update packages that carry their own copies.

After updating by either method, find the bundle again before inspecting or changing it. An upgrade can install certifi into your virtual environment even if the environment previously used a copy from another location:

```bash
CERTIFI_BUNDLE=$(.venv/bin/python -c 'import certifi; print(certifi.where())')
ls -l "$CERTIFI_BUNDLE"
```

Again, continue only if this printed a path, and check the target if the file is a symbolic link. If the updated bundle no longer contains the CA, you don't need a manual change.

## Audit the certifi bundle

```bash
trustprune list --app certifi --store "$CERTIFI_BUNDLE" -v
```

Compare the full SHA-256 fingerprint with the one in the CA's advisory. Use the same explicit `--store` path in every command. Without `--store`, trustprune detects one certifi bundle automatically, which may not be the one your application uses.

## Back up and prepare an allowlist

```bash
CERTIFI_BACKUP=$(trustprune backup --app certifi --store "$CERTIFI_BUNDLE")
echo "$CERTIFI_BACKUP"
```

Save the printed backup path, and continue only if the backup succeeded.

An allowlist names the certificates to **keep**. Set `REMOVE` to the lowercase SHA-256 fingerprint of the certificate to remove, without colons. The following script writes every other certificate's fingerprint to a new `keep-certifi.json` file:

```bash
CERTIFI_BUNDLE="$CERTIFI_BUNDLE" REMOVE=55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066 .venv/bin/python - <<'PY'
import hashlib
import json
import os
import ssl
from pathlib import Path

text = Path(os.environ["CERTIFI_BUNDLE"]).read_text(encoding="ascii")
blocks = text.split("-----BEGIN CERTIFICATE-----")[1:]
remove = os.environ["REMOVE"]
fingerprints = []
for block in blocks:
    end = "-----END CERTIFICATE-----"
    pem = "-----BEGIN CERTIFICATE-----" + block.split(end, 1)[0] + end
    der = ssl.PEM_cert_to_DER_cert(pem)
    fingerprints.append(hashlib.sha256(der).hexdigest())

if remove not in fingerprints:
    raise SystemExit("The certificate to remove is not in this bundle.")
keep = sorted(set(fingerprints) - {remove})
if not keep:
    raise SystemExit("No certificates would remain.")
with open("keep-certifi.json", "x", encoding="utf-8") as f:
    json.dump({"fingerprints": keep}, f, indent=2)
    f.write("\n")
PY
```

## Preview and change the bundle

> **Warning:** Removing one root can drop many more certificates from this certifi bundle. Both `allowlist` and `create` also drop certificates on the [built-in blocklists](allowlists.md#blocklisted-certificates) and denylist, even when your allowlist names them. The `allowlist --dry-run` summary's **allowlisted but blocked** count shows how many certificates named in your allowlist would still be dropped for these reasons. The count is omitted if there are none.

```bash
trustprune allowlist --app certifi --store "$CERTIFI_BUNDLE" --file keep-certifi.json --dry-run -v
```

Review every certificate marked for removal, then choose one of these options.

**Create a separate PEM bundle.** This leaves the installed certifi bundle unchanged. Choose an output path that doesn't already exist, because `create` can replace another file there.

```bash
trustprune create --file keep-certifi.json --app certifi --store "$CERTIFI_BUNDLE" --format pem --out ./trusted-ca.pem
trustprune list --file ./trusted-ca.pem -v
```

Pass the new bundle to the client. For Requests:

```python
import requests

response = requests.get("https://example.com", verify="./trusted-ca.pem", timeout=10)
```

Or set the bundle for Requests when starting the application:

```bash
REQUESTS_CA_BUNDLE="$PWD/trusted-ca.pem" .venv/bin/python app.py
```

An explicit CA bundle path passed to `verify` takes precedence over that environment variable. For the standard library, create a context from the separate bundle:

```python
import ssl
import urllib.request

context = ssl.create_default_context(cafile="./trusted-ca.pem")
response = urllib.request.urlopen("https://example.com", context=context, timeout=10)
```

**Change the installed bundle in place.** If the preview removes only the certificates you intend to remove:

```bash
trustprune allowlist --app certifi --store "$CERTIFI_BUNDLE" --file keep-certifi.json
```

A later upgrade or reinstallation of certifi can replace this file, so list the bundle again after updating.

## Verify or restore

Restart the application or notebook kernel so it loads the changed certificates, and test a connection with the library and settings the application actually uses. You can also check a specific bundle with trustprune:

```bash
# Installed certifi bundle
trustprune connect --app certifi --store "$CERTIFI_BUNDLE" -v example.com

# Separate PEM bundle
trustprune connect --app openssl --bundle ./trusted-ca.pem -v example.com
```

If you used a separate PEM bundle, undo the change by restoring the application's previous `verify` argument or environment settings, then restart it. The installed certifi bundle was not changed.

If you changed the installed bundle in place, restore the backup you saved:

```bash
trustprune restore --app certifi --store "$CERTIFI_BUNDLE" --backup "$CERTIFI_BACKUP" --dry-run
trustprune restore --app certifi --store "$CERTIFI_BUNDLE" --backup "$CERTIFI_BACKUP"
```

Restart the application after restoring. Check an older backup before restoring it, because it may contain certificates that a later certifi update removed.

See [Check trust stores after a CA distrust](check-trust-stores-after-ca-distrust.md) for other certificate stores and [How to distrust a root CA in Java's cacerts](java-cacerts-distrust-ca.md) for Java.
