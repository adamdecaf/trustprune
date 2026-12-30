// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/allowlist/gen"
	"github.com/adamdecaf/trustprune/pkg/allowlist/preset"
	"github.com/adamdecaf/trustprune/pkg/cmd"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/ui"
	"github.com/urfave/cli/v3"
)

func addCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "add",
		Usage: "Add certificate(s) to a store",
		UsageText: `trustprune add --file <path> [--app <name>] [--store <path>] [--bundle <pem>] [--dry-run]

  Add a certificate to the platform store
    trustprune add --file <path>

  Add a certificate to an application's store
    trustprune add --file <path> --app <name>

  Add a certificate to a specific certifi bundle, Java keystore, or poppler NSS db.
  --file is the certificate to import. --store is the trust store.
    trustprune add --file <path> --app certifi --store /path/to/cacert.pem
    trustprune add --file <path> --app java --store /path/to/cacerts
    trustprune add --file <path> --app poppler --store /path/to/nssdb

  Add a certificate to an openssl PEM CA bundle. --store is not used for openssl.
    trustprune add --file <path> --app openssl --bundle /path/to/ca-bundle.pem

OFFLINE ROOTS
  --root <dir> changes the Linux platform store (or --app linux), or with --app openssl its
  PEM bundle, inside an offline root filesystem directory instead of the
  host. Platform writes need the Debian/Ubuntu/Alpine layout; a p11-kit
  layout (Fedora/RHEL or Arch) is refused. OpenSSL writes need a PEM
  bundle, not only a hashed cert directory. --app certifi is read-only
  with --root. --app java reads and writes the cacerts keystore in the
  root. --root cannot be combined with --bundle, or with --store unless
  --app java.
    trustprune add --root /mnt/image --file new-root.crt

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagFile("certificate file to import", true),
			flagApp(),
			flagStore(),
			flagBundle(),
			flagDryRun(),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       addBefore,
		Action:       withTrace(st, addAction),
	}
}

func addBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if rootFlagSet(c) {
		if rootPath(c) == "" {
			return ctx, usageExit(c, "--root requires a non-empty directory path")
		}
		if flagString(c, "bundle") != "" || (storePath(c) != "" && !strings.EqualFold(flagString(c, "app"), "java")) {
			return ctx, usageExit(c, "add: --root cannot be combined with --bundle, or with --store unless --app java")
		}
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "add: --bundle names the openssl PEM; --store is only for java/certifi/poppler"); err != nil {
		return ctx, err
	}
	return ctx, rejectIncompatibleStore(c)
}

func addAction(_ context.Context, c *cli.Command) error {
	applyDryRun(c)
	file := flagString(c, "file")
	app := flagString(c, "app")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	if root := rootPath(c); root != "" {
		return cmd.AddCertsInRoot(app, root, path, file)
	}
	if app == "" {
		return cmd.AddCertsFromFile(file)
	}
	if bundle != "" {
		return cmd.AddCertsToAppFromBundle(app, bundle, file)
	}
	if path != "" {
		return cmd.AddCertsToAppFromStore(app, path, file)
	}
	return cmd.AddCertsToAppFromFile(app, file)
}

func allowlistCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "allowlist",
		Usage: "Remove trust from certificates which do not match the allowlist in <path>",
		UsageText: `trustprune allowlist --file <path> [--sha256 <hex>] [--signature <url|path>] [--pubkey <path|key>] [--app <name>] [--store <path>] [--bundle <pem>] [--backup] [--verify-hosts <hosts>] [--verify-file <path>] [--dry-run] [--drop-p256-ca] [--drop-rsa2048-ca] [--force] [--count] [--check] [--format table|json] [-v]

  Remove untrusted certificates from a store for the platform
    trustprune allowlist --file allowlist.json

  Remove untrusted certificates in an app
    trustprune allowlist --file allowlist.json --app java

  --file is a local YAML or JSON allowlist, or an https URL. http:// and any other
  scheme are rejected. Each fingerprints entry must be 64 hex digits after colons,
  spaces, and case are ignored. Other values are an error (40 hex digits add
  "looks like SHA-1"). --sha256 is the SHA-256 of those file bytes (64 hex digits,
  or sha256sum output). It is checked before the allowlist is parsed. A mismatch
  is "<source>: sha256 mismatch: want <expected> got <actual>" (the allowlist path or the redacted URL). --signature is a detached minisign
  signature of those same bytes (a local path or https URL) and requires --pubkey,
  a local minisign public key file or the key itself (not a URL). The signature is
  verified before the allowlist is parsed. Signature downloads use the same https
  rules, timeout, redaction, and 1 MiB cap as --file.
    trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --dry-run
    trustprune allowlist --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml
    trustprune allowlist --file allowlist.yaml --sha256 <64 hex>
    trustprune allowlist --file allowlist.yaml --sha256 "<64 hex>  allowlist.yaml"
    trustprune allowlist --file allowlist.yaml --signature allowlist.yaml.minisig --pubkey minisign.pub

  --store overrides the java, certifi, or poppler store path.
    trustprune allowlist --file allowlist.yaml --app certifi --store /path/to/cacert.pem
    trustprune allowlist --file allowlist.yaml --app java --store /path/to/cacerts
    trustprune allowlist --file allowlist.yaml --app poppler --store /path/to/nssdb

  allowlist refuses to change a store that has no backup. --backup takes one
  first, unless the newest backup of this store already has the same content
  hash (the same check as backup --if-changed). Backup messages go to stderr,
  so --format json output is unchanged. By default, stderr shows only the new
  backup path, or nothing when an existing backup is reused, apart from
  warnings such as when the store cannot be hashed. With --dry-run, a backup
  that would be taken is reported as "dry-run: would back up the <store>
  store first". -v prints the full backup messages, "Backup written to
  <path>" and "Backup up to date, <store> store unchanged since <path>".
    trustprune allowlist --file allowlist.yaml --backup

  --verify-hosts checks each comma-separated host (host, host:port, or an
  IPv6 literal; default port 443) after a real run, with a TLS handshake
  that trusts only the updated store's trusted certificates. It requires
  --backup. It supports the Linux platform store, certifi, openssl, ssl,
  java, and freebsd; other stores are a usage error (exit 2). If any host
  fails certificate verification, the failing hosts are listed, the store
  is restored from the backup --backup took or reused, and the exit status
  is 4. If that restore fails, the exit status is 1 and the error names the
  backup to restore manually. Automatic rollback never honors --force.
  Hosts that cannot be reached (DNS, refused connection, timeout) are
  reported as warnings and do not roll back. With --dry-run or --check it
  prints "would verify N hosts" and dials nothing. --verify-file reads one
  host per line from a file, skipping blank lines and lines starting with
  #. Hosts from both flags are combined and duplicates dropped.
    trustprune allowlist --file allowlist.yaml --backup --verify-hosts example.com,example.org
    trustprune allowlist --file allowlist.yaml --backup --verify-file hosts.txt

  NSS allowlist (firefox, poppler, okular, and Linux chrome) refuses when this directory
  has no backup of its own and the newest backup was recorded for a different
  directory. Back up that store, or pass --force.
    trustprune allowlist --file allowlist.yaml --app poppler --store /path/to/nssdb --force

  Print only how many certificates were removed or untrusted
    trustprune allowlist --file allowlist.yaml --count
    trustprune allowlist --file allowlist.yaml --dry-run --count

  With --dry-run, kept certificates are an aligned SUBJECT/SHA256 table,
  sorted by subject then SHA-256, the same way as list. -v / --verbose adds
  per-certificate remove and keep details and lists unmatched allowlist
  fingerprints. The unmatched count is in the summary line even without -v.
    trustprune allowlist --file allowlist.yaml --dry-run -v

  --format table (default) prints the text plan. json writes a pretty-printed
  plan with kept, removed, unmatched, and blocked certificates. Reasons are
  always included in JSON; -v has no effect with --format json. --count
  --format json prints {"count": N}. An unknown format is a usage error.
    trustprune allowlist --file allowlist.yaml --dry-run --format json
    trustprune allowlist --file allowlist.yaml --count --format json

  --check changes nothing and answers "would allowlist change this store?"
  with the exit status. It plans exactly like --dry-run (and wins if both
  are set), honors --format and --count, and needs no backup. Exit 0: no
  change pending. Exit 3: at least one trusted certificate is not on the
  allowlist, so a real run would remove or untrust it. Certificates the
  store already distrusts, unparsable entries, and allowlist fingerprints
  that match nothing do not count. A store that is missing or unreadable is
  an error (exit 1), not 3.
    trustprune allowlist --file allowlist.yaml --check
    trustprune allowlist --file allowlist.yaml --check --count

  --drop-p256-ca drops CA certificates that use an ECDSA P-256 key, even
  when this allowlist names them. A leaf (site) certificate with a P-256
  key is not dropped for this reason. The default is off. This is ahead
  of Chrome's planned distrust of those CA keys at 00:00:00 UTC on
  15 March 2027. --strict is an alias of --drop-p256-ca.
    trustprune allowlist --file allowlist.yaml --drop-p256-ca --dry-run

  --drop-rsa2048-ca drops CA certificates that use an RSA-2048 key, even
  when this allowlist names them. A leaf (site) certificate with an
  RSA-2048 key is not dropped for this reason. The default is off. This
  is a fire drill only; Chrome has not scheduled distrust of RSA-2048
  CA keys. --strict-keys is an alias of --drop-rsa2048-ca.
    trustprune allowlist --file allowlist.yaml --drop-rsa2048-ca --dry-run

  Remove untrusted certificates in an explicit OpenSSL PEM CA bundle
    trustprune allowlist --app openssl --file allowlist.json --bundle /path/to/ca-bundle.pem

OFFLINE ROOTS
  --root <dir> changes the Linux platform store (or --app linux), or with --app openssl its
  PEM bundle, inside an offline root filesystem directory instead of the
  host. Platform writes need the Debian/Ubuntu/Alpine layout; a p11-kit
  layout (Fedora/RHEL or Arch) is refused. OpenSSL writes need a PEM
  bundle, not only a hashed cert directory. --app certifi is read-only
  with --root. --app java reads and writes the cacerts keystore in the
  root. --root cannot be combined with --bundle, --verify-hosts, or
  --verify-file, or with --store unless --app java.
    trustprune allowlist --root /mnt/image --file allowlist.yaml

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagFile("local YAML/JSON allowlist or https URL", true),
			flagAllowlistSHA256(),
			flagAllowlistSignature(),
			flagAllowlistPubKey(),
			flagApp(),
			flagStore(),
			flagBundle(),
			flagAllowlistForce(),
			flagAllowlistBackup(),
			flagAllowlistVerifyHosts(),
			flagAllowlistVerifyFile(),
			flagDryRun(),
			flagAllowlistStrict(),
			flagAllowlistStrictKeys(),
			flagAllowlistCount(),
			flagAllowlistFormat(),
			flagCheck("plan like --dry-run, change nothing, and exit 3 when certificates would be removed or untrusted (needs no backup)"),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       allowlistBefore,
		Action:       withTrace(st, allowlistAction),
	}
}

func allowlistBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if rootFlagSet(c) {
		if rootPath(c) == "" {
			return ctx, usageExit(c, "--root requires a non-empty directory path")
		}
		if flagString(c, "bundle") != "" || (storePath(c) != "" && !strings.EqualFold(flagString(c, "app"), "java")) {
			return ctx, usageExit(c, "allowlist: --root cannot be combined with --bundle, or with --store unless --app java")
		}
		if flagString(c, "verify-hosts") != "" || flagString(c, "verify-file") != "" {
			return ctx, usageExit(c, "allowlist: --root cannot be combined with --verify-hosts or --verify-file yet")
		}
	}
	if _, err := cmd.NormalizeAllowlistFormat(c.String("format")); err != nil {
		return ctx, usageExit(c, err.Error())
	}
	if err := checkAllowlistSource(c, "file"); err != nil {
		return ctx, err
	}
	cmd.SetAllowlistVerify(flagString(c, "verify-hosts"), flagString(c, "verify-file"))
	if err := cmd.PrepareAllowlistVerify(flagString(c, "app"), c.Bool("backup")); err != nil {
		var vu cmd.ErrVerifyUsage
		if errors.As(err, &vu) {
			return ctx, usageExit(c, err.Error())
		}
		return ctx, err
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "allowlist: --bundle names the openssl PEM; --store is only for java/certifi/poppler"); err != nil {
		return ctx, err
	}
	return ctx, rejectIncompatibleStore(c)
}

func allowlistAction(_ context.Context, c *cli.Command) error {
	applyDryRun(c)
	// --check plans exactly like --dry-run and takes precedence over it.
	check := c.Bool("check")
	if check {
		store.SetDryRun(true)
	}
	cmd.SetAllowlistCheck(check)
	defer cmd.SetAllowlistCheck(false)
	store.SetDryRunVerbose(isVerbose(c))
	store.SetForceRestore(c.Bool("force"))
	store.SetAllowlistCountOnly(c.Bool("count"))
	cmd.SetAllowlistBackup(c.Bool("backup"))
	store.ToolVersion = Version
	format, err := cmd.NormalizeAllowlistFormat(c.String("format"))
	if err != nil {
		return usageExit(c, err.Error())
	}
	store.SetAllowlistFormat(format)
	file := flagString(c, "file")
	opts := allowlistFetchOpts(c)
	opts.Strict = c.Bool("drop-p256-ca")
	opts.StrictKeys = c.Bool("drop-rsa2048-ca")
	app := flagString(c, "app")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	out := c.Root().Writer
	switch {
	case rootPath(c) != "":
		err = cmd.AllowlistInRoot(app, rootPath(c), storePath(c), file, opts, out)
	case app == "":
		err = cmd.AllowlistForPlatform(file, opts, out)
	case bundle != "":
		err = cmd.AllowlistForBundle(app, file, bundle, opts, out)
	case path != "":
		err = cmd.AllowlistForAppWithStore(app, path, file, opts, out)
	default:
		err = cmd.AllowlistForApp(app, file, opts, out)
	}
	return pendingOrErr(err)
}

// checkAllowlistSource rejects a non-https allowlist URL, a bad --sha256,
// --sha256 with no allowlist path, and an incomplete --signature/--pubkey
// pair. flagName is "file" or "allowlist".
func checkAllowlistSource(c *cli.Command, flagName string) error {
	ref := flagString(c, flagName)
	pin := flagString(c, "sha256")
	if pin != "" && ref == "" {
		return usageExit(c, fmt.Sprintf("--sha256 requires --%s", flagName))
	}
	if pin != "" {
		if err := allowlist.ValidateSHA256Pin(pin); err != nil {
			return usageExit(c, "invalid --sha256: want 64 hex digits")
		}
	}
	sig := flagString(c, "signature")
	pub := flagString(c, "pubkey")
	if sig != "" && pub == "" {
		return usageExit(c, "--signature requires --pubkey")
	}
	if pub != "" && sig == "" {
		return usageExit(c, "--pubkey requires --signature")
	}
	if sig != "" && ref == "" {
		return usageExit(c, fmt.Sprintf("--signature requires --%s", flagName))
	}
	if sig != "" {
		if err := allowlist.ValidateSignatureRef(sig); err != nil {
			return usageExit(c, err.Error())
		}
	}
	if pub != "" {
		if err := allowlist.ValidatePubKeyRef(pub); err != nil {
			return usageExit(c, err.Error())
		}
	}
	if ref != "" {
		if err := allowlist.ValidateRef(ref); err != nil {
			return usageExit(c, err.Error())
		}
	}
	return nil
}

func allowlistFetchOpts(c *cli.Command) allowlist.FetchOptions {
	return allowlist.FetchOptions{
		SHA256:    flagString(c, "sha256"),
		Signature: flagString(c, "signature"),
		PubKey:    flagString(c, "pubkey"),
	}
}

func appsCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "apps",
		Usage: "List supported apps and whether each store was found",
		UsageText: `trustprune apps [--format json]

  List every supported application store and show whether each was found on
  this machine along with its store path.

  Detection is read-only and never modifies certificate stores.

  Default output is a header row then one aligned line per store:
    APP       STATUS     PATH
    chrome    found      /home/you/.pki/nssdb
    firefox   not-found  -

  JSON output (same fields):
    trustprune apps --format json
`,
		Flags: []cli.Flag{
			flagAppsFormat(),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       appsBefore,
		Action:       withTrace(st, appsAction),
	}
}

// appsBefore treats an unknown --format as a usage error (exit 2), like
// the other commands' --format checks.
func appsBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if format := c.String("format"); !cmd.KnownAppsFormat(format) {
		return ctx, usageExit(c, cmd.UnknownAppsFormatError(format).Error())
	}
	return ctx, nil
}

func appsAction(_ context.Context, c *cli.Command) error {
	return cmd.ListApps(c.String("format"))
}

func discoverCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "discover",
		Usage: "Find every CA bundle and truststore under a path",
		UsageText: `trustprune discover [path] [--format json]

  Walk a directory tree and report every CA bundle and truststore found:
  vendored PEM bundles (cacert.pem from certifi, pip, botocore, AWS CLI, and
  gcloud, ca-bundle.crt, ca-certificates.crt, cert.pem), Java cacerts and
  other JKS or PKCS#12 truststores, and NSS databases (cert9.db, cert8.db).
  Each row shows the path, the app or runtime that owns it, the kind, and
  the certificate count. ? means the count needs a password or a legacy
  cert8.db reader.

  The walk starts at path, or at the current directory when path is omitted.
  Discovery is read-only, makes no network calls, and runs no external
  programs. It does not load --blocklist-url. A file reached through several
  symlinks or hard links is listed once. Directory symlinks are followed only inside the walked tree.
  Unreadable files and directories are skipped.

  With --root <dir>, the tree is an offline root filesystem and path is a
  path inside it (default /). Reported paths are then paths inside the root.
    trustprune --root /mnt/image discover

  Default output is a header row then one aligned line per store:
    PATH                                          OWNER    KIND       CERTIFICATES
    /app/.venv/lib/python3.12/site-packages/certifi/cacert.pem  certifi  pem  121

  JSON output (array of {path, owner, kind, certificates, aliases}):
    trustprune discover /app --format json
`,
		Flags: []cli.Flag{
			flagDiscoverFormat(),
		},
		ArgValidator: discoverArgValidator,
		Before:       discoverBefore,
		Action:       withTrace(st, discoverAction),
	}
}

func discoverBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if format := c.String("format"); !cmd.KnownDiscoverFormat(format) {
		return ctx, usageExit(c, cmd.UnknownDiscoverFormatError(format).Error())
	}
	return ctx, nil
}

func discoverAction(_ context.Context, c *cli.Command) error {
	root := ""
	if rootFlagSet(c) {
		root = rootPath(c)
	}
	return cmd.Discover(root, c.Args().First(), c.String("format"))
}

func backupCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "backup",
		Usage: "Take a backup of the specified certificate store",
		UsageText: `trustprune backup [--app <name>] [--store <path>] [--bundle <pem>] [--if-changed] [--keep <N>] [--dry-run]

  Backup a certificate store. This can be done for the platform or a given app.
  On macOS (platform store; not --app stores such as certifi), backup also
  records the admin trust settings next to the login keychain exports, as
  admin-trust-settings.plist, or as an empty admin-trust-settings.absent
  marker when there are no admin trust settings.
  Each backup is a trustprune-backup-YYYYMMDDTHHMMSSZ directory (UTC, -2, -3, ...
  on a same-second collision) with a trustprune-backup.json manifest that
  records the store and a hash of its certificates and trust settings.

  --if-changed skips the backup (exit 0) when the newest backup of this store
  has the same hash. Repeated runs on an unchanged store leave one backup.
    trustprune backup --if-changed

  --keep N removes all but the newest N trustprune backups of this store after
  backing up. Only directories with a manifest for this store are removed. Older
  backups without a manifest and anything else in the backup directory are left
  alone. N must be 1 or more. With --dry-run it lists what would be removed.
    trustprune backup --if-changed --keep 5

  Java: --store <cacerts> overrides trust-store search and backs up that keystore.
  Certifi: --store <cacert.pem> overrides discovery and backs up that bundle.
  Poppler: --store <dir> is pdfsig -nssdir and backs up that NSS db.
  OpenSSL: --bundle <ca-bundle.pem> backs up that PEM file instead of discovery.
    trustprune backup --app openssl --bundle /path/to/ca-bundle.pem

OFFLINE ROOTS
  --root <dir> reads the Linux platform store (or --app linux), or with --app openssl,
  --app certifi, or --app java that app's store, inside an offline root
  filesystem directory instead of the host. --root cannot be combined
  with --bundle, or with --store unless --app java.
    trustprune backup --root /mnt/image

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagApp(),
			flagStore(),
			flagBundle(),
			flagBackupIfChanged(),
			flagBackupKeep(),
			flagDryRun(),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       backupBefore,
		Action:       withTrace(st, backupAction),
	}
}

func backupBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if rootFlagSet(c) {
		if rootPath(c) == "" {
			return ctx, usageExit(c, "--root requires a non-empty directory path")
		}
		if flagString(c, "bundle") != "" || (storePath(c) != "" && !strings.EqualFold(flagString(c, "app"), "java")) {
			return ctx, usageExit(c, "backup: --root cannot be combined with --bundle, or with --store unless --app java")
		}
	}
	if c.IsSet("keep") && c.Int("keep") < 1 {
		return ctx, usageExit(c, fmt.Sprintf("backup: --keep must be 1 or more, got %d", c.Int("keep")))
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "backup: --bundle names the openssl PEM; do not pass --store with --bundle"); err != nil {
		return ctx, err
	}
	return ctx, rejectIncompatibleStore(c)
}

func backupAction(_ context.Context, c *cli.Command) error {
	applyDryRun(c)
	app := flagString(c, "app")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	store.ToolVersion = Version
	opts := cmd.BackupOptions{IfChanged: c.Bool("if-changed"), Keep: c.Int("keep")}
	if root := rootPath(c); root != "" {
		return cmd.BackupInRootOpts(app, root, storePath(c), opts)
	}
	if app == "" {
		return cmd.BackupForPlatformOpts(opts)
	}
	if bundle != "" {
		return cmd.BackupForBundleOpts(bundle, opts)
	}
	if path != "" {
		return cmd.BackupForAppWithFileOpts(app, path, opts)
	}
	return cmd.BackupForAppOpts(app, opts)
}

func chainCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "chain",
		Usage: "Show the certificate chain for a file or URL",
		UsageText: `trustprune chain [--app <name>] [--store <path>] [--bundle <pem>] (--file <path> | <path> | --url <url> | <url>) [--untrusted] [--expired] [--revoked] [--all] [--remote] [--format text|json] [-v]

Show the certificate chain for a local file or a URL. The store is only listed.
Nothing is added, removed, or backed up. Pass the target as --file <path>,
--url <url>, or one positional argument. A positional argument that names an
existing regular file is read like --file. Any other positional argument is a
host or URL, like --url. A bare host is treated as https. Do not combine a
positional argument with --file or --url. --url implies --remote. A positional
URL still needs --remote to dial.

The default table uses trusted, in-date certificates that are not on the
offline Chromium, Mozilla, OneCRL, Apple, CCADB, or Microsoft disabled blocklists. Columns match connect -v:
INDEX, SUBJECT, ISSUER, NOT-AFTER, SHA256, LABELS. SHA256 is a 16-character prefix.
-v, --verbose prints the full 64-character SHA-256 in that table.
JSON always uses the full fingerprint. SUBJECT is the display name only.
LABELS is "-" when none apply. Several labels are comma-separated with no
spaces. The leaf is shown even when it is not in the store. Other
certificates outside the store, expired or not-yet-valid certificates, and
blocklisted certificates are omitted unless the matching flag is set.
Included certificates are labeled untrusted, expired, not yet valid, and/or
blocklisted. --expired covers a past NotAfter and a future NotBefore.
--revoked does not use OCSP or CRLs.

An incomplete chain exits 1. The table or JSON is written first and is
not an ERROR: line. Text prints a note. JSON sets complete to false.
missing_issuer is the issuer name when no issuer was found, and is omitted
for a cycle or a chain that is too long. stopped_at is the last certificate
found, and is omitted when the chain is complete. A complete chain exits 0.

  File (PEM or DER), using an explicit OpenSSL CA bundle as the trust store
    trustprune chain --file leaf.pem --app openssl --bundle /path/to/ca-bundle.pem
    trustprune chain leaf.pem --app openssl --bundle /path/to/ca-bundle.pem
    trustprune chain --file leaf.pem --app openssl --bundle /path/to/ca-bundle.pem -v

  Include a private CA that is not in the trusted store
    trustprune chain --file leaf.pem --untrusted

  Include expired, not-yet-valid, or blocklisted certificates
    trustprune chain --file leaf.pem --expired
    trustprune chain --file leaf.pem --revoked

  Include untrusted, expired, not-yet-valid, and blocklisted certificates
    trustprune chain --file leaf.pem --all

  Look up the TLS chain when no local certificate matches the host.
  --url implies --remote. A positional URL still needs --remote to dial.
    trustprune chain --url example.com
    trustprune chain example.com --remote
    trustprune chain --url https://example.com --untrusted
    trustprune chain --url example.com --format json

  --store overrides java, certifi, or poppler. --bundle requires --app openssl.

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagApp(),
			flagStore(),
			flagBundle(),
			flagFile("certificate file (PEM or DER) to show a chain for (instead of a positional path)", false),
			flagURL("host or URL to show a chain for (instead of a positional URL; implies --remote)"),
			flagChainUntrusted(),
			flagChainExpired(),
			flagChainRevoked(),
			flagChainAll(),
			flagChainRemote(),
			flagChainFormat(),
		},
		ArgValidator: chainArgValidator,
		Before:       chainBefore,
		Action:       withTrace(st, chainAction),
	}
}

func chainBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if _, err := cmd.NormalizeChainFormat(c.String("format")); err != nil {
		return ctx, usageExit(c, err.Error())
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "chain: --bundle names the openssl PEM to read; --store is only for java/certifi/poppler"); err != nil {
		return ctx, err
	}
	if err := rejectIncompatibleStore(c); err != nil {
		return ctx, err
	}
	target, err := parseChainTarget(flagString(c, "file"), flagString(c, "url"), c.Args().Slice())
	if err != nil {
		return ctx, usageExit(c, err.Error())
	}
	if c.Bool("remote") && target.url == "" {
		return ctx, usageExit(c, "--remote requires a URL")
	}
	if target.file == "" && target.url == "" {
		return ctx, usageExit(c, "provide a certificate file (--file) or a URL (--url)")
	}
	return ctx, nil
}

func chainAction(_ context.Context, c *cli.Command) error {
	target, err := parseChainTarget(flagString(c, "file"), flagString(c, "url"), c.Args().Slice())
	if err != nil {
		if isUsageErr(err) {
			return usageExit(c, err.Error())
		}
		return err
	}
	opts := cmd.ChainOptions{
		App:       flagString(c, "app"),
		StorePath: storePath(c),
		Bundle:    flagString(c, "bundle"),
		File:      target.file,
		Untrusted: c.Bool("untrusted"),
		Expired:   c.Bool("expired"),
		Revoked:   c.Bool("revoked"),
		All:       c.Bool("all"),
		Remote:    c.Bool("remote") || flagString(c, "url") != "",
		Format:    c.String("format"),
		Verbose:   isVerbose(c),
	}
	if target.url != "" {
		u, err := cmd.NormalizeConnectURL(target.url)
		if err != nil {
			return err
		}
		opts.URL = u
	}
	return cmd.ShowChain(c.Root().Writer, opts)
}

func connectCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "connect",
		Usage: "Attempt to load a remote URL with the platform (or app) store",
		UsageText: `trustprune connect [--app <name>] [--store <path>] [--bundle <pem>] [-v] [--format text|json] (--url <url> | <url>)

Attempt an HTTPS connect with the given certificate store. A bare host is accepted
and treated as https. Pass the target as --url <url> or as one positional argument.
Explicit http:// is rejected. If --app is provided then the certificates for that
application are loaded and used for the connection.

  --store <path> overrides discovery for --app java (cacerts), --app certifi (cacert.pem), and --app poppler (NSS db).
  --bundle <pem> with --app openssl loads that PEM CA bundle instead of discovery. --store is not used for openssl.
  -v, --verbose prints the verified chain after the one-line summary. Columns are INDEX, SUBJECT, ISSUER, NOT-AFTER, SHA256, LABELS. LABELS is "-" on a verified chain. When verification fails it prints the chain the server presented. It has no effect with --format json.
  --format text (default) or json. An unknown format is a usage error.

  Bare host, one-line success:
    trustprune connect google.com
    ok https://google.com tls1.3 root=<name> sha256=<16 hex> leaf-expires=<YYYY-MM-DD>

  Verified chain:
    trustprune connect -v google.com

  JSON object (full hex sha256; -v is ignored):
    trustprune connect --format json google.com

  Failure:
    ERROR: https://expired.badssl.com: certificate expired 2015-04-12

  -v after a verification failure prints the chain from that failed handshake (same columns).
  LABELS is "not in store" when that certificate is missing from the selected store, and "-" when it is in the store.
  The add/allowlist hint is printed only when verification fails with an unknown authority.
  allowlist only keeps or removes certificates already in the store; it does not add a missing CA.
  Add a missing CA with add --file. After it is in the store, include its sha256 under fingerprints in an allowlist file so a later allowlist run keeps it.
    to add a missing CA, run: trustprune add --file <cert>
    after it is in the store, include sha256 <64 hex> under fingerprints in an allowlist file so a later allowlist run keeps it
  An expired site certificate gets a short note that adding a root won't help.

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagApp(),
			flagStore(),
			flagBundle(),
			flagURL("remote URL to connect to (instead of a positional URL)"),
			flagConnectFormat(),
		},
		ArgValidator: connectArgValidator,
		Before:       connectBefore,
		Action:       withTrace(st, connectAction),
	}
}

func connectBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if _, err := cmd.NormalizeConnectFormat(c.String("format")); err != nil {
		return ctx, usageExit(c, err.Error())
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "connect: --bundle names the openssl PEM; --store is only for java/certifi/poppler"); err != nil {
		return ctx, err
	}
	return ctx, rejectIncompatibleStore(c)
}

func connectAction(_ context.Context, c *cli.Command) error {
	app := flagString(c, "app")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	u, err := parseConnectURL(c.String("url"), c.Args().Slice())
	if err != nil {
		if isUsageErr(err) {
			return usageExit(c, err.Error())
		}
		return err
	}
	opts := cmd.ConnectOptions{
		Verbose: isVerbose(c),
		Format:  c.String("format"),
		Bundle:  bundle,
	}
	if app == "" {
		return cmd.ConnectWithPlatformStore(u, opts)
	}
	if bundle != "" {
		return cmd.ConnectWithAppStoreBundle(u, app, bundle, opts)
	}
	if path != "" {
		return cmd.ConnectWithAppStoreFile(u, app, path, opts)
	}
	return cmd.ConnectWithAppStore(u, app, opts)
}

func createCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "create",
		Usage: "Write a PEM bundle, Java truststore, or unsigned Apple configuration profile of allowlisted certificates without changing the store",
		UsageText: `trustprune create --file <path> [--sha256 <hex>] [--signature <url|path>] [--pubkey <path|key>] [--app <name>] [--store <path>] [--bundle <pem>] [--format pem|jks|pkcs12|mobileconfig] [--out <path>] [--check]

  Write trusted certificates that match an allowlist.
  pem (the default) is a PEM bundle. jks and pkcs12 are Java truststores.
  mobileconfig is an unsigned Apple configuration profile that adds those
  roots. It does not remove Apple's preinstalled iOS roots and does not
  include private keys. A successful write prints a one-line note on
  stderr: "NOTE: adds roots only; enable full trust after install." After
  a manual install, enable SSL/TLS trust in Settings > General > About >
  Certificate Trust Settings. The store is only read. Nothing is removed,
  added, or backed up.

  Platform store, PEM on stdout. --file is a local YAML or JSON allowlist, or an
  https URL. --sha256 is the SHA-256 of those file bytes (64 hex digits, or
  sha256sum output). A mismatch is "<source>: sha256 mismatch: want <expected> got <actual>" (the allowlist path or the redacted URL).
  --signature is a detached minisign signature of those bytes (local path or
  https URL) and requires --pubkey (a local minisign public key file or the key
  itself, not a URL). Both are checked before the allowlist is parsed.
    trustprune create --file allowlist.yaml
    trustprune create --file https://trustprune.com/downloads/allowlists/mozilla-included.yaml --out mozilla-roots.pem

  Write the bundle to a file (mode 0644). Stdout stays empty.
    trustprune create --file allowlist.yaml --out ca-bundle.pem

  Java truststore. --out is required. The password defaults to changeit.
  Set TRUSTPRUNE_JAVA_STOREPASS to override it. A custom password is passed
  to keytool with -storepass:env, not argv. There is no password flag.
    trustprune create --file allowlist.yaml --format jks --out trusted.jks
    trustprune create --file allowlist.yaml --format pkcs12 --out trusted.p12

  Application store. --store overrides java, certifi, or poppler.
    trustprune create --file allowlist.yaml --app java --out java-cas.pem
    trustprune create --file allowlist.yaml --app certifi --store /path/to/cacert.pem --out kept.pem
    trustprune create --file allowlist.yaml --app poppler --store /path/to/nssdb --out kept.pem

  Read an explicit OpenSSL PEM CA bundle. The file is not modified.
    trustprune create --app openssl --file allowlist.yaml --bundle /path/to/ca-bundle.pem --out kept.pem

  --format accepts pem (the default), jks, pkcs12, and mobileconfig. Any other value is a usage error.
    trustprune create --file allowlist.yaml --format pem
    trustprune create --file allowlist.yaml --format mobileconfig --out roots.mobileconfig

  jks and pkcs12 require --out. keytool writes the truststore (JAVA_HOME/bin,
  then PATH, then ~/.local/bin). A missing keytool is an error. Aliases are
  sha256-<fingerprint>. The truststore is written to a temp file in the
  destination directory and renamed into place.

  --check writes nothing. With --format pem and --out, it compares the
  SHA-256 fingerprints of the certificates create would write with the ones
  in the existing file. Exit 0: the file is up to date. Exit 3: the file is
  missing or its set of certificates differs. Any other format, or no --out,
  is a usage error (exit 2).
    trustprune create --file allowlist.yaml --out ca-bundle.pem --check

  An allowlist that matches no trusted certificate fails before any output file is created.
  --out equal to the store path, or a path inside a directory store, is refused.

OFFLINE ROOTS
  --root <dir> reads the Linux platform store (or --app linux), or with --app openssl,
  --app certifi, or --app java that app's store, inside an offline root
  filesystem directory instead of the host. --root cannot be combined
  with --bundle, or with --store unless --app java.
    trustprune create --root /mnt/image --file allowlist.yaml --out roots.pem

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagFile("local YAML/JSON allowlist or https URL", true),
			flagAllowlistSHA256(),
			flagAllowlistSignature(),
			flagAllowlistPubKey(),
			flagApp(),
			flagStore(),
			flagBundle(),
			flagCreateFormat(),
			flagCheck("write nothing; exit 3 when --out is missing or its certificates differ from what create would write (--format pem with --out only)"),
			flagOut("write the PEM bundle, Java truststore, or unsigned configuration profile to this path (mode 0644). Required for jks and pkcs12; pem and mobileconfig default to stdout", false),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       createBefore,
		Action:       withTrace(st, createAction),
	}
}

func createBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if rootFlagSet(c) {
		if rootPath(c) == "" {
			return ctx, usageExit(c, "--root requires a non-empty directory path")
		}
		if flagString(c, "bundle") != "" || (storePath(c) != "" && !strings.EqualFold(flagString(c, "app"), "java")) {
			return ctx, usageExit(c, "create: --root cannot be combined with --bundle, or with --store unless --app java")
		}
	}
	if err := checkAllowlistSource(c, "file"); err != nil {
		return ctx, err
	}
	format, err := cmd.NormalizeCreateFormat(c.String("format"))
	if err != nil {
		return ctx, usageExit(c, err.Error())
	}
	if cmd.CreateFormatRequiresOut(format) && flagString(c, "out") == "" {
		return ctx, usageExit(c, cmd.CreateOutRequiredError(format).Error())
	}
	if c.Bool("check") {
		if err := cmd.ValidateCreateCheck(format, flagString(c, "out")); err != nil {
			return ctx, usageExit(c, err.Error())
		}
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "create: --bundle names the openssl PEM to read; --store is only for java/certifi/poppler"); err != nil {
		return ctx, err
	}
	return ctx, rejectIncompatibleStore(c)
}

func createAction(_ context.Context, c *cli.Command) error {
	opts := cmd.CreateOptions{
		AllowlistPath: flagString(c, "file"),
		SHA256:        flagString(c, "sha256"),
		Signature:     flagString(c, "signature"),
		PubKey:        flagString(c, "pubkey"),
		Format:        c.String("format"),
		Out:           flagString(c, "out"),
		Check:         c.Bool("check"),
		Stdout:        c.Root().Writer,
		Stderr:        c.Root().ErrWriter,
	}
	app := flagString(c, "app")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	var err error
	switch {
	case rootPath(c) != "":
		err = cmd.CreateInRootStore(app, rootPath(c), storePath(c), opts)
	case app == "":
		err = cmd.CreateForPlatform(opts)
	case bundle != "":
		err = cmd.CreateForBundle(app, bundle, opts)
	case path != "":
		err = cmd.CreateForAppWithStore(app, path, opts)
	default:
		err = cmd.CreateForApp(app, opts)
	}
	return pendingOrErr(err)
}

func diffCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "diff",
		Usage: "Compare two certificate files",
		UsageText: `trustprune diff [--format text|json] [-v] <left> <right>

Compare two certificate files. The first path is the left side and the
second is the right side. There is no network access.

Each file is decoded the same way as list --file: PEM, DER, an Apple
configuration profile (.mobileconfig: unsigned XML or a signed CMS/PKCS#7
wrapper; the signature is not verified), Mozilla certdata.txt, or a
gzip-compressed form of those (a .gz suffix or a gzip magic header).
Comments around a PEM CERTIFICATE block are ignored. Other PEM block
types are ignored. DER is one certificate. A file with no certificate
is an error.

When both files contain one certificate, diff prints the fields that
differ. When either file contains more than one, diff compares the
bundles by SHA-256 fingerprint. A certificate only in the left file is
removed. A certificate only in the right file is added. Duplicates in
one file count once.

Exit status is 0 when the certificates match and 1 when they differ.
The report is on stdout and is not an ERROR: line. A file that cannot
be read, or that contains no certificate, exits 1 with ERROR: on stderr.
The wrong number of paths, or an unknown --format, is a usage error
(exit 2).

Fields, in report order: subject, issuer, serial, validity, key, sans,
sha256, signature_algorithm.

  subject and issuer are full distinguished names.
  serial is the decimal serial number.
  validity is NotBefore and NotAfter in UTC (RFC3339), joined by " .. ".
  key is the public key type and size, such as RSA-2048.
  sans are DNS names, email addresses, IP addresses, and URIs, in that order.
  sha256 is the hex SHA-256 fingerprint of the certificate.
  signature_algorithm is the signature algorithm, such as SHA256-RSA.

Text (the default) prints one line per differing field. Identical
certificates print "identical".

  trustprune diff old.pem new.pem
  subject: "CN=Old" != "CN=New"

  trustprune diff --format json old.pem new.der

JSON is one object. differences lists only fields that differ.
Single-certificate JSON has no mode field.
An unknown format is a usage error and names json and text.

Bundle text prints one line per changed certificate. A certificate
only in the left file starts with "-". A certificate only in the
right file starts with "+". Each line is the SHA-256 fingerprint,
then the subject. Removed lines come first, then added lines. Each
group is sorted by subject, then fingerprint. A summary line follows.
Identical bundles print "identical".

  trustprune diff backup.pem live.pem
  - <64 hex> Old CA
  + <64 hex> New CA
  removed 1 added 1 unchanged 2

-v or --verbose prints left: and right: paths before the bundle text.
It has no effect on JSON. Single-certificate text does not print paths.

  trustprune diff -v backup.pem live.pem
  left: backup.pem
  right: live.pem
  - <64 hex> Old CA
  + <64 hex> New CA
  removed 1 added 1 unchanged 2

Bundle JSON sets mode to "bundle". removed and added are arrays of
subject and sha256. They are empty arrays when nothing changed.
`,
		Flags: []cli.Flag{
			flagDiffFormat(),
		},
		ArgValidator: diffArgValidator,
		Before:       diffBefore,
		Action:       withTrace(st, diffAction),
	}
}

func diffBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if _, err := cmd.NormalizeDiffFormat(c.String("format")); err != nil {
		return ctx, usageExit(c, err.Error())
	}
	return ctx, nil
}

func diffAction(_ context.Context, c *cli.Command) error {
	args := c.Args().Slice()
	if len(args) != 2 {
		return usageExit(c, "expected two certificate files")
	}
	err := cmd.DiffCertificates(args[0], args[1], cmd.DiffOptions{
		Format:  c.String("format"),
		Verbose: isVerbose(c),
	})
	if errors.Is(err, cmd.ErrCertificatesDiffer) {
		return differExit{}
	}
	return err
}

func genAllowlistCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "gen-allowlist",
		Usage: "Create an allowlist from various sources",
		UsageText: `trustprune gen-allowlist --out <where> [--hosts <hosts>] [--presets <names>] [--no-presets] [--file <file>] [--from <type>] [--drop-p256-ca] [--drop-rsa2048-ca] [--stats] [-v]

  Generate an allowlist and write it to the filesystem. (At wherever --out points to.)
  The --out extension chooses the format: .json writes JSON; .yaml or .yml writes YAML.

  Platform presets (macOS Apple/update hosts, Linux apt repos, Windows update hosts)
  are included by default when generation runs. Use --presets to target another OS,
  or --no-presets to skip them.

  Build an allowlist for a few hostnames (typical small server / PEM bundle)
    trustprune gen-allowlist --out allowlist.yaml --hosts example.com,api.example.com

  Include a Linux allowlist on another OS
    trustprune gen-allowlist --out allowlist.yaml --hosts example.com --presets linux
    trustprune gen-allowlist --out allowlist.yaml --presets linux

  Generate an allowlist from browser history
    trustprune gen-allowlist --out allowlist.yaml --from firefox

  Hosts only, without the default platform preset
    trustprune gen-allowlist --out allowlist.yaml --hosts example.com --no-presets

  Also, you can pass --file to read newline-delimited https URLs, or a Tranco-style
  rank,domain CSV (https:// is prefixed onto each domain). Gzip files are accepted.
    trustprune gen-allowlist --file <path> --out allowlist.yaml

  Generate an allowlist from all browsers on a computer
    trustprune gen-allowlist --from browsers --out allowlist.yaml

  Print connection and timing stats to stderr
    trustprune gen-allowlist --out allowlist.yaml --hosts example.com --stats

  -v, --verbose prints full fingerprints in the summary table. The default
  prints the first 16 characters.

  --drop-p256-ca omits CA certificates that use an ECDSA P-256 key from
  the generated file and prints a NOTE for each one. A leaf (site)
  certificate with a P-256 key is not omitted for this reason. The
  default is off. --strict is an alias of --drop-p256-ca.
    trustprune gen-allowlist --out allowlist.yaml --hosts example.com --drop-p256-ca

  --drop-rsa2048-ca omits CA certificates that use an RSA-2048 key from
  the generated file and prints a NOTE for each one. A leaf (site)
  certificate with an RSA-2048 key is not omitted for this reason. The
  default is off. This is a fire drill only; Chrome has not scheduled
  distrust of RSA-2048 CA keys. --strict-keys is an alias of
  --drop-rsa2048-ca.
    trustprune gen-allowlist --out allowlist.yaml --hosts example.com --drop-rsa2048-ca

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagOut("where to write the allowlist (.json, .yaml, or .yml)", true),
			flagHosts(),
			flagPresets(),
			flagNoPresets(),
			flagFile("newline-delimited https URLs or a Tranco-style rank,domain CSV", false),
			flagFrom(),
			flagAllowlistStrict(),
			flagAllowlistStrictKeys(),
			flagGenAllowlistStats(),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       genAllowlistBefore,
		Action:       withTrace(st, genAllowlistAction),
	}
}

func genAllowlistBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if c.IsSet("presets") && c.Bool("no-presets") {
		return ctx, usageExit(c, "--presets and --no-presets cannot be used together")
	}
	if c.IsSet("hosts") {
		if _, err := preset.ParseHosts(c.String("hosts")); err != nil {
			return ctx, usageExit(c, err.Error())
		}
	}
	if c.IsSet("presets") {
		if _, err := preset.ParseNames(c.String("presets")); err != nil {
			return ctx, usageExit(c, err.Error())
		}
	}
	if c.IsSet("from") {
		if _, err := gen.ParseFromSources(c.String("from")); err != nil {
			return ctx, usageExit(c, err.Error())
		}
	}
	return ctx, nil
}

func genAllowlistAction(_ context.Context, c *cli.Command) error {
	from := flagString(c, "from")
	file := flagString(c, "file")
	hosts := flagString(c, "hosts")
	presets := flagString(c, "presets")
	if from == "" && file == "" && !c.IsSet("hosts") && !c.IsSet("presets") {
		return cli.ShowSubcommandHelp(c)
	}
	return cmd.GenerateAllowlist(cmd.GenerateAllowlistOptions{
		Output:     flagString(c, "out"),
		From:       from,
		File:       file,
		Hosts:      hosts,
		Presets:    presets,
		NoPresets:  c.Bool("no-presets"),
		Strict:     c.Bool("drop-p256-ca"),
		StrictKeys: c.Bool("drop-rsa2048-ca"),
		Verbose:    isVerbose(c),
		Stats:      c.Bool("stats"),
	})
}

func listCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List the currently installed and trusted certificates",
		UsageText: `trustprune list [options]

  List certificates currently installed on the platform or application.

  List certificates from an application
    trustprune list --app firefox

  Acrobat prints a read-only report of AATL, EUTL, and Windows store trust
  settings. It does not list address book entries. When Acrobat is not
  installed it exits 1 with an ERROR that names what was looked for.
    trustprune list --app acrobat

  List certificates from a file (no --app). --file here is not a store path.
  A regular file may be PEM, DER, an Apple configuration profile
  (.mobileconfig: unsigned XML or a signed CMS/PKCS#7 wrapper), Mozilla certdata.txt, or gzip compressed
  (.gz suffix or gzip magic). A directory is a pulled Android cacerts folder
  of <hash>.0 PEM or DER files, or .crt/.cer/.der exports of user-installed CAs.
  A file that cannot be parsed is an error that names the path, including
  with --count.
    trustprune list --file <path>
    trustprune list --file roots.mobileconfig

  Guide-only Android report: a compact ranked table of certificates in
  that directory that the allowlist (and built-in denylist) would not
  keep (SUBJECT, REASON, DAYS, SHA-256 preview, LABELS, and a footer
  "N to disable of M"). REASON is short (for example "distrust 2024-11-30"
  or "not allowlisted"); blocklist sources stay in LABELS. JSON keeps the
  full distrust_after timestamp. Settings and adb steps print only with -v.
  --format json and --count are supported. trustprune does not write to
  the device. --allowlist is required and does not need --ui web.
    trustprune list --app android --file <dir> --allowlist <path>
    trustprune list --app android --file <dir> --allowlist <path> --format json
    trustprune list --app android --file <dir> --allowlist <path> --count

  List certificates from a Java keystore, certifi bundle, or poppler NSS db (skips discovery).
  The chosen path is included in list output.
    trustprune list --app java --store <cacerts>
    trustprune list --app certifi --store /path/to/cacert.pem
    trustprune list --app poppler --store /path/to/nssdb

  List certificates in an explicit OpenSSL PEM CA bundle
    trustprune list --app openssl --bundle /path/to/ca-bundle.pem

  Download a certificate bundle from a URL and list it (not a TLS site lookup).
  PEM, DER, an Apple configuration profile, and Mozilla certdata.txt are
  accepted, including gzip-compressed bodies (.gz URL path or gzip magic).
  Decompressed size is capped the same way as list --file.
    trustprune list --url <endpoint>

FORMATTING

  Change the output format (Default: ` + ui.DefaultFormat() + `, Options: ` + strings.Join(ui.GetFormats(), ", ") + `)
    trustprune list --format long
    trustprune list --format openssl
    trustprune list --format json

  Table output (the default) adds KEY, DAYS, and LABELS; SUBJECT and ISSUER
  are capped at 40 characters with a mid-ellipsis when cut. -v / --verbose
  adds the full fingerprint, serial, and path, and prints full SUBJECT and ISSUER.
  It also adds SUBJECT-C (the certificate Subject C), COUNTRY (countries named in
  the CCADB Geographic Focus, ISO 3166-1 alpha-2), and OWNER (the CCADB CA owner).
  COUNTRY and OWNER are "-" when the certificate is not in CCADB, and COUNTRY is
  also "-" when the focus names no country, such as "Global". In the table, OWNER
  is capped at 40 characters with a mid-ellipsis when cut; tsv and json keep the
  full owner. --format json adds
  subject_country, ccadb_owner, ccadb_geographic_focus, and ccadb_countries.
    trustprune list -v
    trustprune list --verbose

  --country XX shows only certificates from one country (ISO 3166-1 alpha-2, any case).
  A certificate is kept when XX is its Subject C or one of the countries named in its
  CCADB Geographic Focus. A focus that names several countries matches any of them.
  A certificate that is not in CCADB, or whose focus names no country (such as
  "Global"), is matched only by its Subject C. --count counts the certificates kept.
  When nothing matches, list prints an empty listing and exits 0. A value that is not
  two ASCII letters is a usage error (exit 2). --app acrobat prints a trust settings
  report, not certificates, and cannot be combined with --country (exit 2).
    trustprune list --country US
    trustprune list --country jp -v

  DAYS (non-verbose table): "expired" when NotAfter is past; "N!" when 0 <= N < 90 days
  remain; plain N otherwise. -v and --format json keep numeric days (json also has expired).
  LABELS is "-" when none apply. Values come from the built-in denylist and the
  Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists:
  deny, distrusted (a recorded Mozilla distrust-after date that has passed),
  and blocklist:chromium, blocklist:mozilla, blocklist:onecrl, blocklist:apple,
  blocklist:ccadb, blocklist:microsoft. Several labels are joined with a comma
  and no spaces. --format json adds blocklists (an array of those short names)
  and distrust_after (UTC RFC 3339, omitted when unset).

  Only show the count of certificates found
    trustprune list --count
    trustprune list --app java --count
    trustprune list --file <path> --count
    trustprune list --count --format json

  Show the certificates on a local webpage (Default: ` + ui.DefaultUI() + `, Options: ` + strings.Join(ui.GetUIs(), ", ") + `)
    trustprune list --ui web

  That page has a checkbox per certificate (checked means keep) and a
  Download allowlist button. --allowlist pre-checks certificates that
  allowlist would keep. It may be a local YAML or JSON file or an https URL.
  --sha256 is the SHA-256 of those file bytes (64 hex digits, or sha256sum
  output). A mismatch is "<source>: sha256 mismatch: want <expected> got <actual>" (the allowlist path or the redacted URL). --signature
  is a detached minisign signature of those bytes (local path or https URL)
  and requires --pubkey (a local minisign public key file or the key itself,
  not a URL). The page leaves the trust store unchanged.
    trustprune list --ui web --allowlist allowlist.json
    trustprune list --ui web --allowlist https://trustprune.com/downloads/allowlists/mozilla-included.yaml
    trustprune list --ui web --allowlist allowlist.json --signature allowlist.json.minisig --pubkey minisign.pub

  Write formatted output to a file instead of stdout (--out <path>, every --format and --count)
    trustprune list --format json --out certs.json
    trustprune list --format observatory --out report.yaml

OFFLINE ROOTS
  --root <dir> reads the Linux platform store (or --app linux), or with --app openssl,
  --app certifi, or --app java that app's store, inside an offline root
  filesystem directory instead of the host. --root cannot be combined
  with --file, --url, or --bundle, or with --store unless --app java.
    trustprune list --root /mnt/image --count

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagApp(),
			flagStore(),
			flagFile("PEM, DER, .mobileconfig (unsigned XML or signed CMS/PKCS#7), Mozilla certdata.txt, or gzip-compressed certificate file, or a pulled Android cacerts directory (also with --app android)", false),
			flagBundle(),
			flagURL("download a certificate bundle from the URL and list it (PEM, DER, .mobileconfig, Mozilla certdata.txt, or gzip; not a TLS site lookup)"),
			flagCount(),
			flagListFormat(),
			flagOut("write formatted output to a file instead of stdout (every --format and --count)", false),
			flagUI(),
			flagListAllowlist(),
			flagAllowlistSHA256(),
			flagAllowlistSignature(),
			flagAllowlistPubKey(),
			flagListCountry(),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       listBefore,
		Action:       withTrace(st, listAction),
	}
}

func listBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if rootFlagSet(c) {
		if rootPath(c) == "" {
			return ctx, usageExit(c, "--root requires a non-empty directory path")
		}
		if flagString(c, "file") != "" || flagString(c, "url") != "" || flagString(c, "bundle") != "" || (storePath(c) != "" && !strings.EqualFold(flagString(c, "app"), "java")) {
			return ctx, usageExit(c, "list: --root cannot be combined with --file, --url, or --bundle, or with --store unless --app java")
		}
	}
	format := c.String("format")
	if !ui.KnownFormat(format) {
		return ctx, usageExit(c, ui.UnknownFormatError(format).Error())
	}
	// --count ignores --ui, so only check --ui when it is used.
	if !c.Bool("count") && !ui.KnownUI(c.String("ui")) {
		return ctx, usageExit(c, ui.UnknownUIError(c.String("ui")).Error())
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	app := flagString(c, "app")
	file := flagString(c, "file")
	if isAndroidListApp(app) {
		if file == "" {
			return ctx, usageExit(c, "list --app android requires --file <dir> (a pulled Android cacerts directory)")
		}
		if flagString(c, "allowlist") == "" {
			return ctx, usageExit(c, "list --app android requires --allowlist <path>")
		}
		if !strings.EqualFold(format, ui.DefaultFormat()) && !strings.EqualFold(format, "json") {
			return ctx, usageExit(c, "list --app android --format supports table and json")
		}
	} else if app != "" && file != "" {
		return ctx, usageExit(c, "--file lists a PEM file and cannot be combined with --app; use --store to override a java, certifi, or poppler path")
	}
	if err := rejectStoreWithBundle(c, "list: pass --bundle for the openssl PEM, or --store for a java/certifi/poppler path, not both"); err != nil {
		return ctx, err
	}
	if err := checkAllowlistSource(c, "allowlist"); err != nil {
		return ctx, err
	}
	if flagString(c, "allowlist") != "" && !strings.EqualFold(flagString(c, "ui"), "web") && !isAndroidListApp(app) {
		return ctx, usageExit(c, "--allowlist requires --ui web or --app android")
	}
	if c.IsSet("country") {
		// Check the raw value so surrounding whitespace is rejected too.
		if country := c.String("country"); !ui.IsCountryCode(country) {
			return ctx, usageExit(c, fmt.Sprintf("--country %q: want an ISO 3166-1 alpha-2 code such as US", country))
		}
		if strings.EqualFold(app, "acrobat") {
			return ctx, usageExit(c, "list --app acrobat prints a trust settings report, not certificates, and cannot be combined with --country")
		}
	}
	return ctx, rejectIncompatibleStore(c)
}

func isAndroidListApp(app string) bool {
	return strings.EqualFold(app, "android")
}

func listAction(_ context.Context, c *cli.Command) error {
	app := flagString(c, "app")
	file := flagString(c, "file")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	cfg := listConfig(c)
	if root := rootPath(c); root != "" {
		return cmd.ListCertsInRoot(app, root, storePath(c), cfg)
	}
	if isAndroidListApp(app) {
		return cmd.ListAndroidGuide(file, cfg)
	}
	if app == "" {
		if file != "" {
			return cmd.ListCertsFromFile(file, cfg)
		}
		if url := flagString(c, "url"); url != "" {
			return cmd.ListCertsFromURL(url, cfg)
		}
		return cmd.ListCertsForPlatform(cfg)
	}
	if bundle != "" {
		return cmd.ListCertsForBundle(bundle, cfg)
	}
	if path != "" {
		return cmd.ListCertsForAppWithFile(app, path, cfg)
	}
	return cmd.ListCertsForApp(app, cfg)
}

func restoreCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:  "restore",
		Usage: "Restore certificate trust from a backup",
		UsageText: `trustprune restore [--app <name>] [--store <path>] [--backup <path>] [--bundle <pem>] [--force] [--dry-run]

  Restore certificates from the latest backup
    trustprune restore

  On macOS (platform store; not --app stores such as certifi), restore also
  replaces the admin trust settings with those recorded in the backup, using
  sudo, which needs an admin login. If the backup recorded that there were no
  admin trust settings, restore clears them. If the backup has no record of
  these settings, as with backups made before they were recorded, restore
  instead resets admin trust settings to unspecified (clearing Always Trust and
  Never Trust) for denied system roots and the Apple Root CAs, and deletes any
  copies of those roots from the System keychain. If importing the admin trust
  settings is denied, for example because the user lacks administrator rights
  or cancels the authorization prompt, restore still attempts to re-add the
  missing login-keychain certificates and exits with status 1, reporting that
  the admin trust settings were NOT restored along with any login-keychain
  restore failure. restore --dry-run prints that step without changing anything.

  Restore the platform store from an explicit backup
    trustprune restore --backup <path>

  Restore an application from its latest matching backup
    trustprune restore --app java

  Java, certifi, and poppler: --store is the store to restore into (same as backup/list).
  --backup selects the backup source. A backup taken from a different path is
  refused before any write unless --force is given.
    trustprune restore --app certifi --store /path/to/venv/.../cacert.pem
    trustprune restore --app java --store /path/to/cacerts --backup /path/to/cacerts-<ts>.bck
    trustprune restore --app java --store /other/cacerts --backup <backup> --force
    trustprune restore --app poppler --store /path/to/nssdb

  OpenSSL: --bundle is the live PEM to restore into. --backup is the backup
  source. A backup recorded for a different PEM is refused unless --force.
    trustprune restore --app openssl --bundle /path/to/ca-bundle.pem
    trustprune restore --app openssl --bundle /path/to/ca-bundle.pem --backup <backup-dir>
    trustprune restore --app openssl --bundle /other/ca-bundle.pem --backup <backup-dir> --force

  NSS (firefox, poppler, okular, and chrome on Linux): backups record the profile directory.
  Restore into a different profile, or from a backup with no recorded profile,
  is refused before any write unless --force.
    trustprune restore --app firefox
    trustprune restore --app firefox --backup <backup-dir> --force

OFFLINE ROOTS
  --root <dir> changes the Linux platform store (or --app linux), or with --app openssl its
  PEM bundle, inside an offline root filesystem directory instead of the
  host. Platform writes need the Debian/Ubuntu/Alpine layout; a p11-kit
  layout (Fedora/RHEL or Arch) is refused. OpenSSL writes need a PEM
  bundle, not only a hashed cert directory. --app certifi is read-only
  with --root. --app java reads and writes the cacerts keystore in the
  root. --root cannot be combined with --bundle, or with --store unless
  --app java.
    trustprune restore --root /mnt/image

APPS
  Supported apps: ` + store.FormatAppsHelpLine(),
		Flags: []cli.Flag{
			flagApp(),
			flagStore(),
			flagBackup(),
			flagBundle(),
			flagForce(),
			flagDryRun(),
		},
		ArgValidator: rejectPositionalArgs,
		Before:       restoreBefore,
		Action:       withTrace(st, restoreAction),
	}
}

func restoreBefore(ctx context.Context, c *cli.Command) (context.Context, error) {
	if rootFlagSet(c) {
		if rootPath(c) == "" {
			return ctx, usageExit(c, "--root requires a non-empty directory path")
		}
		if flagString(c, "bundle") != "" || (storePath(c) != "" && !strings.EqualFold(flagString(c, "app"), "java")) {
			return ctx, usageExit(c, "restore: --root cannot be combined with --bundle, or with --store unless --app java")
		}
	}
	if err := checkBundleFlag(c); err != nil {
		return ctx, err
	}
	if err := rejectStoreWithBundle(c, "restore: --bundle names the openssl PEM to restore into; --store is only for java/certifi/poppler"); err != nil {
		return ctx, err
	}
	return ctx, rejectIncompatibleStore(c)
}

func restoreAction(_ context.Context, c *cli.Command) error {
	applyDryRun(c)
	store.SetForceRestore(c.Bool("force"))
	app := flagString(c, "app")
	bundle := flagString(c, "bundle")
	path := storePath(c)
	backup := flagString(c, "backup")
	if root := rootPath(c); root != "" {
		return cmd.RestoreInRoot(app, root, storePath(c), backup)
	}
	if app == "" {
		// Pass path through. Before already rejects a non-empty --store with
		// no app; Restore repeats that check so a missed Before cannot fall
		// through to the platform store.
		return cmd.Restore("", path, backup)
	}
	if bundle != "" {
		return cmd.RestoreForBundle(app, backup, bundle)
	}
	if path != "" {
		if _, err := store.ForAppWithStore(app, path); err != nil {
			return err
		}
		return cmd.Restore(app, path, backup)
	}
	return cmd.Restore(app, "", backup)
}

func versionCommand(st *runState) *cli.Command {
	return &cli.Command{
		Name:         "version",
		Usage:        "Show the version of trustprune",
		UsageText:    "trustprune version",
		ArgValidator: rejectPositionalArgs,
		Action: withTrace(st, func(_ context.Context, c *cli.Command) error {
			if isVerbose(c) {
				printVersionVerbose(c.Root().Writer)
				return nil
			}
			printVersion(c.Root().Writer)
			return nil
		}),
	}
}

func checkBundleFlag(c *cli.Command) error {
	if err := cmd.CheckBundleFlag(c.Name, flagString(c, "app"), flagString(c, "bundle")); err != nil {
		return usageExit(c, err.Error())
	}
	return nil
}

func rejectStoreWithBundle(c *cli.Command, msg string) error {
	if flagString(c, "bundle") != "" && storePath(c) != "" {
		return usageExit(c, msg)
	}
	return nil
}
