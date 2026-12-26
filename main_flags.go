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
	"fmt"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist/gen"
	"github.com/adamdecaf/trustprune/pkg/allowlist/preset"
	"github.com/adamdecaf/trustprune/pkg/cmd"
	"github.com/adamdecaf/trustprune/pkg/ui"
	"github.com/urfave/cli/v3"
)

func flagApp() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "app",
		Usage: "application store to operate on",
		Local: true,
	}
}

func flagStore() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "store",
		Usage:     "trust-store path for --app java (cacerts), --app certifi (cacert.pem), or --app poppler (NSS db)",
		TakesFile: true,
		Local:     true,
	}
}

func flagFile(usage string, required bool) *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "file",
		Usage:     usage,
		Required:  required,
		TakesFile: true,
		Local:     true,
	}
}

func flagBackup() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "backup",
		Usage:     "backup to restore from",
		TakesFile: true,
		Local:     true,
	}
}

func flagBundle() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "bundle",
		Usage:     "with --app openssl: explicit PEM CA bundle",
		TakesFile: true,
		Local:     true,
	}
}

func flagURL(usage string) *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "url",
		Usage: usage,
		Local: true,
	}
}

func flagFrom() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "from",
		Usage: "sources to capture URLs from (comma-separated: " + strings.Join(gen.FromSources(), ", ") + ")",
		Local: true,
	}
}

func flagHosts() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "hosts",
		Usage: "comma-separated hostnames or https URLs to include",
		Local: true,
	}
}

func flagPresets() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "presets",
		Usage: "comma-separated preset names to include (default: this OS platform preset). Names: " + strings.Join(preset.Names(), ", "),
		Local: true,
	}
}

func flagNoPresets() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "no-presets",
		Usage:       "do not include the default platform preset",
		HideDefault: true,
		Local:       true,
	}
}

func flagOut(usage string, required bool) *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "out",
		Usage:     usage,
		Required:  required,
		TakesFile: true,
		Local:     true,
	}
}

func flagListFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       fmt.Sprintf("output format (default: %s, options: %s)", ui.DefaultFormat(), strings.Join(ui.GetFormats(), ", ")),
		Value:       ui.DefaultFormat(),
		HideDefault: true,
		Local:       true,
	}
}

// flagAppsFormat stays empty by default so `apps` stays terse.
// Do not use ui.DefaultFormat here: that is the list table format.
// ListApps accepts "" and "short" as the terse listing, and "json".
// The usage names short, the value users can pass, rather than terse,
// which apps rejects.
func flagAppsFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: short, options: json, short)",
		HideDefault: true,
		Local:       true,
	}
}

func flagDiscoverFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: table, options: json)",
		HideDefault: true,
		Local:       true,
	}
}

func flagUI() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "ui",
		Usage:       fmt.Sprintf("presentation (default: %s, options: %s)", ui.DefaultUI(), strings.Join(ui.GetUIs(), ", ")),
		Value:       ui.DefaultUI(),
		HideDefault: true,
		Local:       true,
	}
}

// flagListAllowlist is the allowlist for the list --ui web checklist.
// list already uses --file for a certificate PEM, so this is a separate flag.
// The value is a local JSON or YAML file, or an https URL, the same allowlist
// `allowlist --file` reads.
func flagListAllowlist() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "allowlist",
		Usage:     "with --ui web, or with --app android, local YAML/JSON allowlist or https URL (same as allowlist --file)",
		TakesFile: true,
		Local:     true,
	}
}

// flagListCountry is the list --country filter.
func flagListCountry() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "country",
		Usage: "show only certificates from this ISO 3166-1 alpha-2 country (certificate Subject C or CCADB Geographic Focus, any case)",
		Local: true,
	}
}

// flagAllowlistSHA256 is the optional SHA-256 of the allowlist file bytes.
// It is checked before the allowlist is parsed. allowlist and create pin
// --file. list pins --allowlist.
func flagAllowlistSHA256() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "sha256",
		Usage: "SHA-256 of the allowlist file bytes (64 hex digits, or sha256sum output); checked before the allowlist is parsed",
		Local: true,
	}
}

// flagAllowlistSignature is a detached minisign signature of the allowlist
// file bytes (--signature). It is checked with --pubkey before the
// allowlist is parsed.
func flagAllowlistSignature() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "signature",
		Usage:     "detached minisign signature of the allowlist file bytes (local path or https URL); requires --pubkey; checked before the allowlist is parsed",
		TakesFile: true,
		Local:     true,
	}
}

// flagAllowlistPubKey is the minisign public key used with --signature.
// It is a local file or the key itself, never a URL.
func flagAllowlistPubKey() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "pubkey",
		Usage:     "minisign public key for --signature (local file or the key itself; not a URL)",
		TakesFile: true,
		Local:     true,
	}
}

func flagCount() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "count",
		Usage:       "output the count of certificates instead of each certificate",
		HideDefault: true,
		Local:       true,
	}
}

// flagVerbose is the shared -v/--verbose flag. It is persistent (Local is
// false) so it is accepted on the root before a subcommand
// (trustprune -v list) and on every command (trustprune list -v). Do not
// also attach it to subcommands: a second definition panics or shadows
// the root value. Read it with isVerbose so both names work.
func flagVerbose() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "verbose",
		Aliases:     []string{"v"},
		Usage:       "verbose output",
		HideDefault: true,
	}
}

// flagNonInteractive and flagNoEscalate are global (persistent) flags for
// unattended runs (issue #631). Both are accepted before or after the
// subcommand.
func flagNonInteractive() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "non-interactive",
		Usage:       "never prompt for a password: run sudo with -n and fail if root is needed but unavailable (also TRUSTPRUNE_NONINTERACTIVE=1)",
		HideDefault: true,
	}
}

func flagNoEscalate() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "no-escalate",
		Usage:       "never run sudo or su; fail if a change needs root and the process is not root",
		HideDefault: true,
	}
}

// flagRoot is a global (persistent) flag for operating on an offline root
// filesystem (issue #635). Accepted before or after the subcommand.
func flagRoot() *cli.StringFlag {
	return &cli.StringFlag{
		Name:      "root",
		Usage:     "operate on an offline root filesystem directory instead of the host (currently supported for list, backup, allowlist, add, restore, create, and discover)",
		TakesFile: true,
	}
}

// isVerbose reports whether -v or --verbose was set on c or an ancestor.
// urfave/cli v3 looks up both the flag name and its aliases, so either
// form sets the same value.
func isVerbose(c *cli.Command) bool {
	return c.Bool("verbose") || c.Bool("v")
}

// flagConnectFormat is connect --format text (default) or json.
// Do not use ui.DefaultFormat here: that is the list table format.
func flagConnectFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: text, options: " + cmd.ConnectFormats + ")",
		Value:       "text",
		HideDefault: true,
		Local:       true,
	}
}

// flagCreateFormat is create --format pem (default), jks, pkcs12, or mobileconfig.
// Do not use ui.DefaultFormat here: that is the list table format.
func flagCreateFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: pem, options: " + cmd.CreateFormats + ")",
		Value:       "pem",
		HideDefault: true,
		Local:       true,
	}
}

// flagDiffFormat is diff --format text (default) or json.
// Do not use ui.DefaultFormat here: that is the list table format.
func flagDiffFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: text, options: " + cmd.DiffFormats + ")",
		Value:       "text",
		HideDefault: true,
		Local:       true,
	}
}

// flagChainFormat is chain --format text (default) or json.
// Do not use ui.DefaultFormat here: that is the list table format.
func flagChainFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: text, options: " + cmd.ChainFormats + ")",
		Value:       "text",
		HideDefault: true,
		Local:       true,
	}
}

func flagGenAllowlistStats() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "stats",
		Usage:       "print connection and timing stats to stderr",
		HideDefault: true,
		Local:       true,
	}
}

// flagBackupIfChanged is backup --if-changed.
func flagBackupIfChanged() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "if-changed",
		Usage:       "skip the backup when the newest backup of this store has the same content",
		HideDefault: true,
		Local:       true,
	}
}

// flagBackupKeep is backup --keep N.
func flagBackupKeep() *cli.IntFlag {
	return &cli.IntFlag{
		Name:        "keep",
		Usage:       "after backing up, keep only the newest `N` trustprune backups of this store",
		HideDefault: true,
		Local:       true,
	}
}

// flagAllowlistBackup is allowlist --backup.
func flagAllowlistBackup() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "backup",
		Usage:       "back up the store first unless the newest backup already matches it",
		HideDefault: true,
		Local:       true,
	}
}

func flagAllowlistVerifyHosts() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "verify-hosts",
		Usage: "after allowlist, check these comma-separated hosts over TLS with the updated store; roll back and exit 4 on certificate failures (requires --backup)",
		Local: true,
	}
}

func flagAllowlistVerifyFile() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "verify-file",
		Usage: "like --verify-hosts, with one host per line from this file (# comments and blank lines skipped)",
		Local: true,
	}
}

func flagDryRun() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "dry-run",
		Usage:       "preview changes without writing to stores",
		HideDefault: true,
		Local:       true,
	}
}

// flagAllowlistCount prints only how many certificates allowlist removed
// or untrusted. It is separate from list --count, which counts certificates
// in a store.
func flagAllowlistCount() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "count",
		Usage:       "print only the number of certificates removed or untrusted",
		HideDefault: true,
		Local:       true,
	}
}

// flagCheck is --check on allowlist and create: change nothing and exit 3
// when changes are pending.
func flagCheck(usage string) *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "check",
		Usage:       usage,
		HideDefault: true,
		Local:       true,
	}
}

// flagAllowlistFormat is allowlist --format table (default) or json.
// Do not use ui.DefaultFormat here: that is the list table format.
func flagAllowlistFormat() *cli.StringFlag {
	return &cli.StringFlag{
		Name:        "format",
		Usage:       "output format (default: table, options: " + cmd.AllowlistFormats + ")",
		Value:       "table",
		HideDefault: true,
		Local:       true,
	}
}

// flagVersion is the root --version alias of the version command.
// -version and -V select it. There is no -v alias: -v/--verbose is
// flagVerbose on every command.
func flagVersion() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "version",
		Aliases:     []string{"V"},
		Usage:       "print the version",
		HideDefault: true,
		Local:       true,
	}
}

func flagChainUntrusted() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "untrusted",
		Usage:       "include certificates that are not in the trusted store",
		HideDefault: true,
		Local:       true,
	}
}

func flagChainExpired() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "expired",
		Usage:       "include expired and not-yet-valid certificates",
		HideDefault: true,
		Local:       true,
	}
}

func flagChainRevoked() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "revoked",
		Usage:       "include certificates on the offline Chromium, Mozilla, OneCRL, Apple, CCADB, and Microsoft disabled blocklists (labeled blocklisted; no OCSP or CRL)",
		HideDefault: true,
		Local:       true,
	}
}

func flagChainAll() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "all",
		Usage:       "include untrusted, expired, not-yet-valid, and blocklisted certificates",
		HideDefault: true,
		Local:       true,
	}
}

func flagChainRemote() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "remote",
		Usage:       "look up the TLS chain when no local chain is found (30s timeout; implied by --url)",
		HideDefault: true,
		Local:       true,
	}
}

func flagForce() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "force",
		Usage:       "allow restore into a different store path than the backup came from, including an NSS backup with no recorded profile",
		HideDefault: true,
		Local:       true,
	}
}

func flagAllowlistForce() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "force",
		Usage:       "allow an allowlist when the latest NSS backup was taken from a different directory",
		HideDefault: true,
		Local:       true,
	}
}

// flagAllowlistStrict drops CA certificates that use an ECDSA P-256 key
// when applying or generating an allowlist. --drop-p256-ca is the
// primary name; --strict is a documented alias. It defaults to off.
func flagAllowlistStrict() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "drop-p256-ca",
		Aliases:     []string{"strict"},
		Usage:       "drop CA certificates that use an ECDSA P-256 key",
		HideDefault: true,
		Local:       true,
	}
}

// flagAllowlistStrictKeys drops CA certificates that use an RSA-2048
// key when applying or generating an allowlist. --drop-rsa2048-ca is
// the primary name; --strict-keys is a documented alias. It defaults
// to off and is a fire drill only; Chrome has not scheduled distrust
// of those keys.
func flagAllowlistStrictKeys() *cli.BoolFlag {
	return &cli.BoolFlag{
		Name:        "drop-rsa2048-ca",
		Aliases:     []string{"strict-keys"},
		Usage:       "drop CA certificates that use an RSA-2048 key (not a Chrome requirement)",
		HideDefault: true,
		Local:       true,
	}
}
