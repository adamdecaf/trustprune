// Copyright 2018 Adam Shannon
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

package ui

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

type uiface func(certs []*x509.Certificate, cfg *Config) error

var (
	cliFormat = "cli"

	uiOptions = map[string]uiface{
		cliFormat: showCertsOnCli,
		"web":     showCertsOnWeb,
	}
)

// KnownUI reports whether name is a list presentation (case-insensitive).
func KnownUI(name string) bool {
	_, ok := uiOptions[strings.ToLower(name)]
	return ok
}

// UnknownUIError reports that name is not a list presentation and lists
// the valid values.
func UnknownUIError(name string) error {
	return fmt.Errorf("unknown ui %q (uis: %s)", name, strings.Join(GetUIs(), ", "))
}

// DefaultUI returns the standard output medium
func DefaultUI() string {
	return cliFormat
}

// GetUIs returns all output mediums, sorted.
func GetUIs() []string {
	out := make([]string, 0, len(uiOptions))
	for k := range uiOptions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type Config struct {
	// If we should only show the certificate count, rather than each one
	Count bool

	// What format to print certificates in, formats are defined in ../main.go and
	// checked in print.go
	Format string

	// Outfile, when non-empty, receives formatted list output (any format,
	// including -count) instead of stdout.
	Outfile string

	// Which user interface to show users, e.g. cli or web
	// Default (and possible) value(s) can be found in the ui package
	UI string

	// Verbose adds the full fingerprint, serial, and dates to table output.
	// A path shared by every row is printed once above the table; mixed paths
	// stay in a PATH column.
	Verbose bool

	// SourcePath is the --file path when listing from a file, or the
	// redacted URL when listing from --url. It is included in JSON and
	// in the verbose table PATH line.
	SourcePath string

	// AllowlistPath is an optional allowlist for the web checklist
	// (list --allowlist): a local YAML or JSON file, or an https URL.
	// When set, certificates that allowlist would keep start checked.
	// When empty, every certificate starts checked. The page is read-only.
	AllowlistPath string

	// AllowlistSHA256 is an optional SHA-256 of the allowlist bytes
	// (list --sha256). Empty skips the check.
	AllowlistSHA256 string

	// AllowlistSignature is an optional detached minisign signature of
	// the allowlist bytes (list --signature), a local path or https URL.
	AllowlistSignature string

	// AllowlistPubKey is the minisign public key for AllowlistSignature
	// (list --pubkey): a local file or the key itself, not a URL.
	AllowlistPubKey string

	// Country, when set, keeps only certificates that MatchesCountry
	// accepts for this ISO 3166-1 alpha-2 code (list --country): the code
	// is the certificate Subject C or one of the countries named in its
	// CCADB Geographic Focus. --count counts the certificates kept.
	Country string
}

// WriteOutput writes to stdout, or stages the write to cfg.Outfile the
// same way as other list output. A set Outfile leaves stdout empty.
func WriteOutput(cfg *Config, write func(io.Writer) error) error {
	return writeToConfiguredOutput(cfg, write)
}

// WriteCount writes the same --count output as list: "N\n", or a
// pretty-printed {"count": N} object when cfg.Format is json
// (case-insensitive). An unknown format keeps the plain line.
func WriteCount(cfg *Config, n int) error {
	return writeToConfiguredOutput(cfg, func(w io.Writer) error {
		if cfg != nil && strings.EqualFold(cfg.Format, jsonFormat) {
			return writeCountJSON(w, n)
		}
		_, err := fmt.Fprintf(w, "%d\n", n)
		return err
	})
}

func ListCertificates(certs []*x509.Certificate, cfg *Config) error {
	return ListCertificatesWithMeta(Meta{}, certs, cfg)
}

// Meta is used to add additional details on the certficiate store
type Meta struct {
	Name    string
	Version string
	Path    string
}

// ListCertificatesWithMeta prints certs using cfg.
// Except for count output, it reorders certs in place before writing:
// case-insensitive subject, then SHA-256 fingerprint. Every format that
// writes certificates (table, long, json, openssl, observatory, and web)
// sees that order.
func ListCertificatesWithMeta(meta Meta, certs []*x509.Certificate, cfg *Config) error {
	if cfg != nil && cfg.SourcePath == "" && meta.Path != "" {
		c := *cfg
		c.SourcePath = meta.Path
		cfg = &c
	}

	filtered := false
	if cfg.Country != "" {
		certs = FilterByCountry(certs, cfg.Country)
		filtered = true
	}

	// -count ignores cfg.UI and the empty-store error. Text formats print "N\n".
	// --format json (case-insensitive) prints a pretty-printed {"count": N}
	// object. Either is written to cfg.Outfile when set so stdout stays empty,
	// the same as other list formats. An unknown format keeps the plain line.
	if cfg.Count {
		return WriteCount(cfg, len(certs))
	}

	// Show something meaningful if there's nothing otherwise. When the
	// store or source path is known, name it, as list --file does.
	// A country filter that keeps nothing is not an error: print an empty
	// listing (an empty table or "[]" for JSON).
	if len(certs) == 0 && !filtered {
		if cfg.SourcePath != "" {
			return fmt.Errorf("no certificates in %s", cfg.SourcePath)
		}
		return errors.New("no certificates to display")
	}

	// One order for every format that writes certificates. Count returned above.
	certutil.Sort(certs)

	if isObservatory(cfg.Format) {
		return writeObservatoryReport(meta, certs, cfg)
	}
	if strings.EqualFold(cfg.Format, jsonFormat) {
		return showCertsOnCliWithPrinter(certs, cfg, jsonPrinter{meta: meta, cfg: cfg})
	}

	fn, ok := uiOptions[strings.ToLower(cfg.UI)]
	if !ok {
		return UnknownUIError(cfg.UI)
	}
	return fn(certs, cfg)
}
