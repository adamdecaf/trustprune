---
layout: default
title: Node.js trust stores
description: "How to make Node.js use a pruned or alternate set of trusted CA certificates instead of the roots compiled into its binary."
parent: Guides
nav_label: "Node.js"
nav_order: 4
---

# Node.js trust stores
{: .no_toc }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

Official Node.js builds compile their default root certificates into the binary. The roots come from Mozilla's NSS `certdata.txt` and are stored in Node's source as `src/node_root_certs.h`. They are a snapshot fixed at each Node.js release and are identical on all supported platforms. Pruning the operating system's trust store therefore does not, by itself, change which roots Node.js trusts. [Node.js root certificate maintenance][roots]

Prepare the replacement as a PEM file of CA certificates. First create the output directory, for example with `mkdir -p /etc/node-ca`, as a user with permission to write to it. `trustprune create` does not create missing parent directories. `trustprune create --app openssl --bundle <input> --file allowlist.yaml --out /etc/node-ca/ca.pem` writes such a file from an existing PEM bundle; see [create](usage-list-create-chain.md#create). The examples below use `/etc/node-ca/ca.pem`.

## Comparison

| Option | Can it remove roots? | Node.js versions |
| --- | --- | --- |
| [`--use-openssl-ca`](#use-openssls-trust-store) with `SSL_CERT_FILE` and `SSL_CERT_DIR` | Yes, if both locations are replaced and no build-time CA file adds roots | `--use-openssl-ca` since v6.11.0; documented for these variables since v7.7.0 |
| [`tls.setDefaultCACertificates()`](#replace-the-defaults-with-a-preload) | Yes | v22.19.0 and later v22.x; v24.5.0 and later, including v25 and newer |
| [`--use-system-ca` / `NODE_USE_SYSTEM_CA`](#add-the-system-store) | No | `--use-system-ca` in v22.15.0 and later v22.x, and v23.8.0 and later (Linux since v23.9.0); `NODE_USE_SYSTEM_CA` in v22.19.0 and later v22.x, and v24.6.0 and later |
| [`NODE_EXTRA_CA_CERTS`](#add-extra-certificates) | No | Since v7.3.0 |
| [Per-connection `ca`](#set-ca-on-a-connection-or-agent) | Yes, only where the application passes it | Long-standing; multiple PEM certificates in one string since v7.5.0 |
| [Custom or distribution build](#custom-builds-and-distribution-packages) | Yes, with `--openssl-use-def-ca-store` | Present at least since v6.17.1 |

## Common limitations

These apply to every option that changes Node's defaults:

- **Applications with their own `ca`.** A connection that passes its own `ca` uses that list instead of the defaults. An application or library that builds its list from `tls.rootCertificates` still trusts the bundled roots. [tls.createSecureContext()][secure-context] [NODE_EXTRA_CA_CERTS][extra]
- **Worker threads.** `tls.setDefaultCACertificates()` affects only the thread that calls it. Command-line flags, `NODE_OPTIONS`, and environment variables are easier to apply to the whole process. Workers inherit the parent's command-line flags by default, but passing an explicit `execArgv` replaces them. [tls.setDefaultCACertificates()][set-default] [Node.js worker threads][workers]
- **Single executable applications.** The application's arguments go to the application, not to Node.js. Put Node.js flags in the application's `execArgv` build setting, or pass them in `NODE_OPTIONS` when the application allows it. With `"execArgvExtension": "none"`, the application ignores `NODE_OPTIONS`; with `"cli"`, it accepts a `--node-options` argument. [Node.js single executable applications][sea]
- **Child processes.** A separately launched Node.js process reads its own flags and environment. It does not automatically receive the parent's command-line flags, but it inherits `NODE_OPTIONS` if it inherits the environment. A preload that changed the defaults in the parent does not change a child unless that child loads the preload too.
- **Existing connections.** Change the defaults before the application opens connections. Restart the process to apply a changed setup to everything.

## Use OpenSSL's trust store

`--use-openssl-ca` makes Node.js use OpenSSL's default certificate locations instead of the bundled roots. On Linux and other platforms where those locations are maintained by the distribution, Node.js then follows the system store. [--use-bundled-ca, --use-openssl-ca][openssl-flag]

To use a specific bundle, set **both** environment variables and pass `--use-openssl-ca` on the command line. This example starts Node.js only if the certificate directory exists and is empty:

```bash
(
  ca_dir=/etc/node-ca/empty
  mkdir -p "$ca_dir" || exit 1
  if ! entries=$(ls -A "$ca_dir"); then
    echo "Cannot read $ca_dir" >&2
    exit 1
  fi
  if [ -n "$entries" ]; then
    echo "$ca_dir is not empty; remove its contents before starting Node.js" >&2
    exit 1
  fi

  SSL_CERT_FILE=/etc/node-ca/ca.pem \
  SSL_CERT_DIR="$ca_dir" \
  node --use-openssl-ca app.js
)
```

`mkdir -p` leaves any existing files in the directory. If the directory contains a hash-named certificate or link, OpenSSL can trust that certificate even when it is not in `SSL_CERT_FILE`. Use a new empty directory or remove unwanted contents before starting Node.js, and keep the directory empty while Node.js runs.

OpenSSL loads a certificate file **and** a certificate directory. Each variable overrides only its own location. If you set only `SSL_CERT_FILE`, OpenSSL's default directory can still add roots. If you set only `SSL_CERT_DIR`, OpenSSL's default file can still add roots. Set the unused one to a directory or file that you have created new or checked to be empty. [OpenSSL manual][openssl-defaults] [Node.js source][node-store]

If Node.js was built with `--openssl-system-ca-path`, it also loads certificates from that build-time PEM file, even when both `SSL_CERT_FILE` and `SSL_CERT_DIR` are set. Check the build configuration of your Node.js package or custom build. If it sets this option, make sure you trust every certificate in that file, or use [the preload method](#replace-the-defaults-with-a-preload) on Node.js v22.19.0 or later v22.x, or v24.5.0 or later (including v25 and newer). The preload replaces the default list without adding the build-time certificates. [Node.js configure.py][configure] [Node.js source][node-store]

Starting with Node.js v8.0.0, both `--use-openssl-ca` and `--use-bundled-ca` are allowed in `NODE_OPTIONS`, which is useful when a wrapper starts Node.js. Node.js v6 and v7 ignore `NODE_OPTIONS`, so use the command-line flag there. [NODE_OPTIONS][node-options]

Caveats:

- `--use-openssl-ca` cannot be combined with `--use-bundled-ca` or `--use-system-ca`, or with `NODE_USE_SYSTEM_CA=1`; Node.js exits with an error. [Node.js source][conflicts]
- `NODE_EXTRA_CA_CERTS` still adds its certificates in this mode. [Node.js source][node-store]
- If you use `SSL_CERT_DIR` for the replacement certificates, the directory needs hash-named links such as `9d66eef0.0`, which `openssl rehash` creates. A single PEM file in `SSL_CERT_FILE` avoids this. On Linux and other Unix-like systems, OpenSSL accepts several directories separated by colons and looks for certificates in each, so check every directory if you pass a list. [OpenSSL manual][openssl-defaults]
- Child processes inherit `SSL_CERT_FILE` and `SSL_CERT_DIR`, so other OpenSSL-based programs they run may use the same certificates. [SSL_CERT_FILE][ssl-file] [SSL_CERT_DIR][ssl-dir]
- OpenSSL clears errors when it sets up its default locations, so a missing file or directory does not necessarily stop Node.js. Connections fail verification if no trusted root remains. [OpenSSL source][openssl-source]
- In this mode, `tls.getCACertificates()` does not list the certificates OpenSSL loads from these locations. Where available, `tls.getCACertificates('system')` reads the OpenSSL file and directory on Linux. [tls.getCACertificates()][get-ca] [Node.js source][node-store]
- On Windows and macOS, this option still uses OpenSSL's file and directory, not the Windows or macOS certificate stores. [Node.js source][node-store]
- The choice between bundled and OpenSSL certificates is read from the process-wide options, so it applies to worker threads too. [Node.js source][node-store]

## Replace the defaults with a preload

`tls.setDefaultCACertificates(certs)` completely replaces the default CA list for subsequent connections. It is available in v22.19.0 and later v22.x, and in v24.5.0 and later (including v25 and newer). [tls.setDefaultCACertificates()][set-default]

Save this as `/etc/node-ca/preload.cjs`:

```cjs
const fs = require('node:fs');
const tls = require('node:tls');

const pem = fs.readFileSync('/etc/node-ca/ca.pem', 'utf8');
const certs = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
if (!certs || certs.length === 0) {
  throw new Error('/etc/node-ca/ca.pem contains no certificates');
}
tls.setDefaultCACertificates(certs);
```

Or save an ES module as `/etc/node-ca/preload.mjs`:

```mjs
import fs from 'node:fs';
import tls from 'node:tls';

const pem = fs.readFileSync('/etc/node-ca/ca.pem', 'utf8');
tls.setDefaultCACertificates([pem]);
```

Load one of them on the command line or through `NODE_OPTIONS`:

```bash
node --require /etc/node-ca/preload.cjs app.js
node --import /etc/node-ca/preload.mjs app.js
NODE_OPTIONS="--require /etc/node-ca/preload.cjs" node app.js
```

On Windows, use a path such as `node --require C:\node-ca\preload.cjs app.js` and use the corresponding path inside the preload.

`tls.getCACertificates(type)`, available in v22.15.0 and later v22.x, and in v23.10.0 and later, reports the certificates: [tls.getCACertificates()][get-ca]

| Type | Result |
| --- | --- |
| `default` (or omitted) | Certificates Node.js TLS clients use by default |
| `system` | System certificates, even if `--use-system-ca` is not enabled |
| `bundled` | The compiled-in Mozilla roots, the same as `tls.rootCertificates` |
| `extra` | Certificates from `NODE_EXTRA_CA_CERTS`, or an empty array |

To replace the bundled roots with the system store, a preload can call `tls.setDefaultCACertificates(tls.getCACertificates('system'))`. To add certificates, pass the current `tls.getCACertificates('default')` together with the additions.

Caveats:

- The replacement also drops certificates from `--use-system-ca` and `NODE_EXTRA_CA_CERTS` unless the preload includes them. If the preload runs first, a later call in the application replaces its list.
- Call it before any TLS connections. Previous sessions cached by the HTTPS agent are not affected. [tls.setDefaultCACertificates()][set-default]
- It changes only the current thread. Preloads run in the main thread and in worker threads, forked processes, and clustered processes, so each of those normally runs the preload itself. A worker created with an explicit `execArgv` may not receive a preload that was given only on the command line. [--require][require] [--import][import] [Node.js worker threads][workers]
- A SEA whose builder disables `NODE_OPTIONS` cannot be given an external preload through that variable. The application itself can still call `tls.setDefaultCACertificates()` at startup. [Node.js single executable applications][sea]
- It uses the same TLS defaults on Windows, macOS, and Linux, because it reads the file you give it. `tls.getCACertificates('system')` on Windows reads the Windows certificate stores. [--use-system-ca][system]

## Add the system store

`--use-system-ca` and `NODE_USE_SYSTEM_CA=1` add system certificates to the bundled roots. They **do not remove** bundled roots, even if the system store has been pruned. Node.js also does not apply system distrust settings to certificates that came from another source. [--use-system-ca][system]

```bash
NODE_USE_SYSTEM_CA=1 node app.js
node --use-system-ca app.js
```

On Linux, Node.js reads the same OpenSSL file and directory as `--use-openssl-ca` and caches the certificates after the first load. On Windows, it reads the Local Machine and Current User certificate stores, including enterprise and Group Policy roots. On macOS, it reads the default and system keychains. On Windows and macOS, `SSL_CERT_FILE` and `SSL_CERT_DIR` do not change which system certificates this option reads. [--use-system-ca][system] [Node.js source][node-store]

`--use-system-ca` is allowed in `NODE_OPTIONS`. Workers inherit it from the parent by default, and a worker's own `execArgv` can include it. The list returned for the system store can contain duplicates. [NODE_OPTIONS][node-options] [tls.getCACertificates()][get-ca]

## Add extra certificates

```bash
NODE_EXTRA_CA_CERTS=/etc/node-ca/private-ca.pem node app.js
```

`NODE_EXTRA_CA_CERTS` adds the certificates in one PEM file to the existing defaults. It **cannot remove** any. It works together with the bundled, OpenSSL, and system modes. [NODE_EXTRA_CA_CERTS][extra] [Node.js source][node-store]

The variable is read only when the process starts. If the file is missing, Node.js warns and continues with the other certificates. The variable is ignored when Node.js runs as setuid root or has Linux file capabilities. An explicit `ca` option also overrides these extra certificates. [NODE_EXTRA_CA_CERTS][extra]

Set the variable before starting the process. Single executable applications and worker threads use the same Node.js TLS implementation. On Windows, give it a Windows file path.

## Set ca on a connection or agent

Pass `ca` to `tls.connect()`, `tls.createSecureContext()`, or an HTTPS request to replace the defaults for that connection:

```js
const fs = require('node:fs');
const tls = require('node:tls');
const https = require('node:https');

const ca = fs.readFileSync('/etc/node-ca/ca.pem');
tls.connect(443, 'example.com', { ca });
https.get('https://example.com', { ca });

const agent = new https.Agent({ ca });
https.get('https://example.com', { agent });
```

This works on older Node.js versions and on every platform, but only for code you can change. It does not change other connections in the same thread or other workers. [tls.createSecureContext()][secure-context] [https.request()][https-request]

**HTTPS global agent.** `https.request()` and `https.get()` use `https.globalAgent` unless the request supplies another agent. Replacing that agent with `https.globalAgent = new https.Agent({ ca })` before requests start changes requests that use the global agent. It does not affect direct `tls.connect()` calls, requests with their own agent or `ca`, or `fetch()`. [https.globalAgent][https-global] [https.request()][https-request]

**fetch and undici.** Node.js `fetch()` uses undici, which does not use `https.globalAgent`. By default it uses Node's default CA certificates, so the process-wide options and the preload above apply to it. Passing `ca` directly to `fetch()` does not change its certificates. For a specific `fetch()` call, or for all `fetch()` calls, install the `undici` package and use a dispatcher: [Node.js fetch()][fetch] [undici Client][undici]

```js
const fs = require('node:fs');
const { Agent, setGlobalDispatcher } = require('undici');

const dispatcher = new Agent({
  connect: { ca: fs.readFileSync('/etc/node-ca/ca.pem') },
});

fetch('https://example.com', { dispatcher });
setGlobalDispatcher(dispatcher); // all fetch calls that use the global dispatcher
```

An application that passes its own dispatcher keeps that dispatcher's settings.

## Custom builds and distribution packages

Building Node.js with `--openssl-use-def-ca-store` makes the OpenSSL store the default:

```bash
./configure --openssl-use-def-ca-store
make -j4
```

Node.js then behaves as if `--use-openssl-ca` were given, and the same notes about `SSL_CERT_FILE` and `SSL_CERT_DIR` apply. [Node.js configure.py][configure] [Node.js source][node-store]

**`--without-bundled-ca` is not a current Node.js configure option.** It is absent from Node's `configure.py` on current main and in v6.17.1, v10.24.1, v12.22.0, v18.20.4, v20.18.0, v22.19.0, and v24.24.0. Use `--openssl-use-def-ca-store` instead. That option changes which store is used by default; and `--use-bundled-ca` can still select the bundled roots.

The separate `--openssl-system-ca-path` option adds a PEM file **in addition to** whichever default store is selected. It does not remove roots. [Node.js configure.py][configure]

Distribution packages differ from the official Node.js binaries. These distributions pass `--openssl-use-def-ca-store` when building their Node.js packages:

- [Debian 13 (trixie)](https://sources.debian.org/src/nodejs/20.19.2+dfsg-1+deb13u3/debian/rules/)
- [Fedora nodejs22 package](https://src.fedoraproject.org/rpms/nodejs22/blob/rawhide/f/nodejs22.spec)
- [Alpine nodejs-current](https://gitlab.alpinelinux.org/alpine/aports/-/blob/master/community/nodejs-current/APKBUILD)

Check the package you actually run. A container image from the official Node.js project, a binary downloaded from nodejs.org, and a distribution package can behave differently. `--use-bundled-ca` switches a build configured this way back to the bundled roots, so launch flags and `NODE_OPTIONS` can override the distribution default. [Node.js source][node-options-source]

Caveats:

- The default applies to all threads and child processes that run that binary, and to single executable applications built from it, unless they override it.
- You are responsible for rebuilding and distributing a custom Node.js build when Node.js releases security fixes.
- Applications that pass their own `ca` are unaffected.
- On Windows, a build with this option reads OpenSSL's default file and directory rather than the Windows certificate store.

## Recommendation

On Node.js v22.19.0 or later v22.x, or v24.5.0 or later (including v25 and newer), use a `--require` preload that calls `tls.setDefaultCACertificates()` with the exact PEM bundle you want. It replaces the whole default list, the result is visible in `tls.getCACertificates()`, and it behaves the same on Linux, macOS, and Windows.

On older Node.js, use `--use-openssl-ca` and set both `SSL_CERT_FILE` and `SSL_CERT_DIR`, after checking whether the build adds a file through [`--openssl-system-ca-path`](#use-openssls-trust-store). If you already use a Debian, Fedora, or Alpine Node.js package built with `--openssl-use-def-ca-store`, pruning that system's store also prunes Node's defaults.

Use `--use-system-ca` or `NODE_EXTRA_CA_CERTS` only when you want to add trust, and use `ca` or an undici dispatcher when only some connections need a different store. Check any application that supplies its own `ca`.

## Sources

- [Node.js command-line options][openssl-flag]
- [Node.js TLS API][secure-context]
- [Node.js root certificate maintenance][roots]
- [Node.js certificate store source][node-store]

[roots]: https://github.com/nodejs/node/blob/009ad9e5e635e5e35290b79653772dc889e5455f/doc/contributing/maintaining/maintaining-root-certs.md
[secure-context]: https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions
[extra]: https://nodejs.org/api/cli.html#node_extra_ca_certsfile
[set-default]: https://nodejs.org/api/tls.html#tlssetdefaultcacertificatescerts
[workers]: https://nodejs.org/api/worker_threads.html#new-workerfilename-options
[sea]: https://nodejs.org/api/single-executable-applications.html#execution-argument-extension
[openssl-flag]: https://nodejs.org/api/cli.html#--use-bundled-ca---use-openssl-ca
[openssl-defaults]: https://docs.openssl.org/3.5/man3/SSL_CTX_load_verify_locations/
[node-store]: https://github.com/nodejs/node/blob/009ad9e5e635e5e35290b79653772dc889e5455f/src/crypto/crypto_context.cc#L1038-L1118
[node-options]: https://nodejs.org/api/cli.html#node_optionsoptions
[conflicts]: https://github.com/nodejs/node/blob/009ad9e5e635e5e35290b79653772dc889e5455f/src/node_options.cc#L132-L369
[ssl-file]: https://nodejs.org/api/cli.html#ssl_cert_filefile
[ssl-dir]: https://nodejs.org/api/cli.html#ssl_cert_dirdir
[get-ca]: https://nodejs.org/api/tls.html#tlsgetcacertificatestype
[require]: https://nodejs.org/api/cli.html#-require-module
[import]: https://nodejs.org/api/cli.html#--importmodule
[system]: https://nodejs.org/api/cli.html#--use-system-ca
[https-request]: https://nodejs.org/api/https.html#httpsrequestoptions-callback
[https-global]: https://nodejs.org/api/https.html#httpsglobalagent
[fetch]: https://nodejs.org/api/globals.html#fetch
[undici]: https://undici.nodejs.org/api/Client
[configure]: https://github.com/nodejs/node/blob/009ad9e5e635e5e35290b79653772dc889e5455f/configure.py#L275-L286
[openssl-source]: https://github.com/nodejs/node/blob/009ad9e5e635e5e35290b79653772dc889e5455f/deps/openssl/openssl/crypto/x509/x509_d2.c#L15-L48
[node-options-source]: https://github.com/nodejs/node/blob/009ad9e5e635e5e35290b79653772dc889e5455f/src/node_options.cc#L1821-L1836
