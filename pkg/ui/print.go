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
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

var (
	defaultFormat = "table"
	printers      = map[string]printer{
		"openssl":  opensslPrinter{},
		"table":    tablePrinter{},
		"tsv":      tsvPrinter{},
		"long":     longPrinter{},
		jsonFormat: jsonPrinter{},
	}

	fingerprintPreviewLength = 16
)

// FingerprintPreviewLength is the SHA-256 prefix width in non-verbose tables.
const FingerprintPreviewLength = 16

// DefaultFormat returns the standard output format
func DefaultFormat() string {
	return defaultFormat
}

// GetFormats returns the names of all output formats, sorted.
func GetFormats() []string {
	out := make([]string, 0, len(printers)+1)
	seen := map[string]bool{}
	for k := range printers {
		out = append(out, k)
		seen[k] = true
	}
	if !seen[observatoryFormat] {
		out = append(out, observatoryFormat)
	}
	sort.Strings(out)
	return out
}

type printer interface {
	close()
	write(io.Writer, []*x509.Certificate) error
}

func getPrinter(name string) (printer, bool) {
	p, ok := printers[strings.ToLower(name)]
	return p, ok
}

// KnownFormat reports whether name is a list output format.
// Matching is case-insensitive, the same as getPrinter. observatory is
// included even though it is not in the printers map.
func KnownFormat(name string) bool {
	if _, ok := getPrinter(name); ok {
		return true
	}
	return strings.EqualFold(name, observatoryFormat)
}

// UnknownFormatError reports that name is not a list output format and
// includes the valid names from GetFormats.
func UnknownFormatError(name string) error {
	return fmt.Errorf("unknown format %q (formats: %s)", name, strings.Join(GetFormats(), ", "))
}

// tableColumnWidth caps the SUBJECT and ISSUER columns of non-verbose
// table output. Verbose table output prints full names.
const tableColumnWidth = 40

// tableMaxLineWidth is the widest a non-verbose table line can be: two capped
// name columns plus KEY, DAYS, the fingerprint preview, and LABELS.
const tableMaxLineWidth = 2*tableColumnWidth + 80

// soonExpiryDays is the exclusive upper bound for the "soon" DAYS marker in
// non-verbose table output (0 ≤ days < soonExpiryDays).
const soonExpiryDays = 90

// formatTableDays formats the DAYS cell for non-verbose table output.
// Expired certs show "expired"; certs with fewer than soonExpiryDays left show
// the day count with a trailing "!" (e.g. "42!"); otherwise the plain integer.
func formatTableDays(days int) string {
	if days < 0 {
		return "expired"
	}
	if days < soonExpiryDays {
		return fmt.Sprintf("%d!", days)
	}
	return fmt.Sprintf("%d", days)
}

// FormatTableDays formats the DAYS cell for non-verbose table output.
// Expired certificates show "expired"; certificates with fewer than 90 days
// left show the day count with a trailing "!" (for example "42!"); otherwise
// the plain integer.
func FormatTableDays(days int) string {
	return formatTableDays(days)
}

// truncateColumn shortens s to at most n runes. The cut is in the middle
// so a distinguishing suffix (for example "- G2") is kept.
func truncateColumn(s string, n int) string {
	r := []rune(s)
	if n <= 0 || len(r) <= n {
		return s
	}
	if n == 1 {
		return "…"
	}
	// Keep more of the suffix than the prefix so tokens like "- EC1" survive.
	suffix := (n - 1) * 2 / 3
	if suffix < 1 {
		suffix = 1
	}
	prefix := n - 1 - suffix
	if prefix < 1 {
		prefix = 1
		suffix = n - 2
		if suffix < 1 {
			return "…"
		}
	}
	return string(r[:prefix]) + "…" + string(r[len(r)-suffix:])
}

// TruncateTableColumn caps a non-verbose table cell at the list
// SUBJECT/ISSUER width, with a mid-ellipsis when cut.
func TruncateTableColumn(s string) string {
	return truncateColumn(s, tableColumnWidth)
}

// FormatTableName is the SUBJECT/ISSUER cell for list table output.
// Verbose output is untruncated; the default table may mid-ellipsis at
// tableColumnWidth.
func FormatTableName(s string, verbose bool) string {
	if verbose {
		return s
	}
	return truncateColumn(s, tableColumnWidth)
}

// tablePrinter outputs a table of the certificates. Each column is as wide as
// its longest header or cell, and columns are separated by two spaces.
// Verbose output adds the full fingerprint, serial, and dates. When every row
// has the same path, that path is printed once as "PATH: <path>" and the PATH
// column is omitted. Mixed paths keep the PATH column.
type tablePrinter struct {
	verbose bool
	path    string
	// fullValues prints SUBJECT, ISSUER, and SHA256-FINGERPRINT in full,
	// as in verbose output, without adding the verbose columns. tsv uses it.
	fullValues bool
	// tsvNames formats SUBJECT and ISSUER with tsvName, which keeps tabs,
	// newlines, and carriage returns. tsv uses it.
	tsvNames bool
	// paths, when non-nil, is one source path per certificate.
	// write reorders it so each path stays with its certificate.
	// Nil uses path for every row. An empty path is printed as "-".
	paths []string
	now   time.Time // zero means time.Now()
}

func (tablePrinter) close() {}
func (p tablePrinter) write(w io.Writer, certs []*x509.Certificate) error {
	now := p.now
	if now.IsZero() {
		now = time.Now()
	}
	orderCertsAndPaths(certs, p.paths)

	headers := []string{"SUBJECT", "ISSUER", "KEY", "DAYS", "SHA256-FINGERPRINT", "LABELS"}
	if p.verbose {
		headers = append(headers[:5], "SERIAL", "PATH", "NOT-BEFORE", "NOT-AFTER", "SUBJECT-C", "COUNTRY", "OWNER", "LABELS")
	}

	rows := make([][]string, len(certs))
	for i := range certs {
		rows[i] = p.tableCells(certs[i], now, i)
	}

	if p.verbose && len(rows) > 0 && columnEqual(rows, columnIndex(headers, "PATH")) {
		if _, err := fmt.Fprintf(w, "PATH: %s\n", rows[0][columnIndex(headers, "PATH")]); err != nil {
			return err
		}
		headers, rows = dropColumn(headers, rows, "PATH")
	}

	_, err := io.WriteString(w, alignTable(headers, rows))
	return err
}

// orderCertsAndPaths reorders certs in place by certutil.Less
// (case-insensitive subject, then SHA-256 fingerprint).
// When paths is non-nil, paths[i] stays with certs[i].
func orderCertsAndPaths(certs []*x509.Certificate, paths []string) {
	if len(certs) < 2 {
		return
	}
	if paths == nil {
		certutil.Sort(certs)
		return
	}
	type item struct {
		cert *x509.Certificate
		path string
		has  bool
	}
	items := make([]item, len(certs))
	for i, cert := range certs {
		it := item{cert: cert}
		if i < len(paths) {
			it.path = paths[i]
			it.has = true
		}
		items[i] = it
	}
	sort.SliceStable(items, func(i, j int) bool {
		return certutil.Less(items[i].cert, items[j].cert)
	})
	for i, it := range items {
		certs[i] = it.cert
		if i < len(paths) {
			if it.has {
				paths[i] = it.path
			} else {
				paths[i] = ""
			}
		}
	}
}

func (p tablePrinter) tableCells(cert *x509.Certificate, now time.Time, i int) []string {
	fingerprint := certutil.GetHexSHA256Fingerprint(*cert)
	fullNames := p.verbose || p.fullValues
	subjectName := certutil.StringifyPKIXName(cert.Subject)
	issuerName := certutil.StringifyPKIXName(cert.Issuer)
	if p.tsvNames {
		subjectName = tsvName(cert.Subject)
		issuerName = tsvName(cert.Issuer)
	}
	subject := FormatTableName(subjectName, fullNames)
	issuer := "="
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		issuer = FormatTableName(issuerName, fullNames)
	}
	key := certutil.FormatKeyLabel(cert)
	daysLeft := certutil.DaysUntilExpiry(cert, now)
	days := formatTableDays(daysLeft)
	fp := fingerprint[:fingerprintPreviewLength]
	if p.verbose {
		days = fmt.Sprintf("%d", daysLeft)
	}
	if p.verbose || p.fullValues {
		fp = fingerprint
	}
	label := formatListLabels(cert, now)
	cells := []string{subject, issuer, key, days, fp}
	if !p.verbose {
		return append(cells, label)
	}
	cells = append(cells,
		cert.SerialNumber.String(),
		p.rowPath(i),
		cert.NotBefore.Format("2006-01-02"),
		cert.NotAfter.Format("2006-01-02"),
	)
	ccadbCells := verboseCCADBCells(cert)
	if !p.tsvNames {
		ccadbCells = verboseCCADBTableCells(cert)
	}
	cells = append(cells, ccadbCells...)
	return append(cells, label)
}

// formatListLabels renders the LABELS column. No labels is "-". Several
// labels are joined with "," and no spaces, the same way chain and connect
// format LABELS.
func formatListLabels(cert *x509.Certificate, now time.Time) string {
	labels := allowlist.ListLabels(cert, now)
	if len(labels) == 0 {
		return "-"
	}
	return allowlist.JoinLabels(labels)
}

// rowPath is the verbose PATH cell for certificate i.
func (p tablePrinter) rowPath(i int) string {
	path := p.path
	if p.paths != nil {
		path = ""
		if i >= 0 && i < len(p.paths) {
			path = p.paths[i]
		}
	}
	if path == "" {
		return "-"
	}
	return path
}

func columnIndex(headers []string, name string) int {
	for i, header := range headers {
		if header == name {
			return i
		}
	}
	return -1
}

func columnEqual(rows [][]string, idx int) bool {
	if idx < 0 || len(rows) == 0 {
		return false
	}
	first := rows[0][idx]
	for _, row := range rows[1:] {
		if row[idx] != first {
			return false
		}
	}
	return true
}

func dropColumn(headers []string, rows [][]string, name string) ([]string, [][]string) {
	idx := columnIndex(headers, name)
	if idx < 0 {
		return headers, rows
	}
	nextHeaders := make([]string, 0, len(headers)-1)
	nextHeaders = append(nextHeaders, headers[:idx]...)
	nextHeaders = append(nextHeaders, headers[idx+1:]...)
	for i, row := range rows {
		if idx >= len(row) {
			continue
		}
		next := make([]string, 0, len(row)-1)
		next = append(next, row[:idx]...)
		next = append(next, row[idx+1:]...)
		rows[i] = next
	}
	return nextHeaders, rows
}

// alignTable left-aligns cells and separates columns with two spaces.
// Each column is as wide as its longest header or cell. There is no minimum
// width. Each row, including the last, ends with a newline. No trailing spaces.
func alignTable(headers []string, rows [][]string) string {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i >= len(widths) {
				break
			}
			if n := utf8.RuneCountInString(cell); n > widths[i] {
				widths[i] = n
			}
		}
	}
	var b strings.Builder
	writeRow := func(cells []string) {
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			b.WriteString(cell)
			if i == len(cells)-1 || i >= len(widths) {
				continue
			}
			if pad := widths[i] - utf8.RuneCountInString(cell); pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		b.WriteByte('\n')
	}
	writeRow(headers)
	for _, row := range rows {
		writeRow(row)
	}
	return b.String()
}

// AlignTable left-aligns cells and separates columns with two spaces, the
// same layout as list table output. Each column is as wide as its longest
// header or cell. Each row, including the last, ends with a newline. There
// are no trailing spaces.
func AlignTable(headers []string, rows [][]string) string {
	return alignTable(headers, rows)
}

// opensslPrinter prints certificates with "openssl x509 -text". The
// temporary file it uses exists only while write runs, so no file is left
// behind, including when there are no certificates to print.
type opensslPrinter struct{}

func (opensslPrinter) printCertificate(w io.Writer, tmpName string, cert []*x509.Certificate) error {
	err := certutil.ToFile(tmpName, cert)
	if err != nil {
		return err
	}

	out, err := exec.Command("openssl", "x509", "-in", tmpName, "-noout", "-text").CombinedOutput()
	if err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, string(out)); err != nil {
		return fmt.Errorf("write openssl output: %w", err)
	}
	return nil
}

// printCertsOpenSSL shells out to openssl (if available) to print out each certificate
func (p opensslPrinter) write(w io.Writer, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return nil
	}
	tmp, err := os.CreateTemp("", "trustprune-print-cert")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpName) }()

	for i := range certs {
		if err := p.printCertificate(w, tmpName, certs[i:i+1]); err != nil {
			return err
		}
	}
	return nil
}

func (opensslPrinter) close() {}

// longPrinter prints each certificate as a multi-line block.
// Empty slice fields stay hidden, matching the former short listing.
type longPrinter struct {
	now time.Time // zero means time.Now()
}

func (longPrinter) close() {}
func (p longPrinter) write(w io.Writer, certs []*x509.Certificate) error {
	certutil.Sort(certs)
	now := p.now
	if now.IsZero() {
		now = time.Now()
	}
	writef := func(format string, args ...any) error {
		_, err := fmt.Fprintf(w, format, args...)
		return err
	}
	for i := range certs {
		if err := writef("Certificate\n"); err != nil {
			return err
		}
		if err := writef("  SHA256 Fingerprint: %s\n", certutil.GetHexSHA256Fingerprint(*certs[i])); err != nil {
			return err
		}
		if err := writef("  SerialNumber: %d\n", certs[i].SerialNumber); err != nil {
			return err
		}
		if err := writef("  Subject: %s\n", certutil.StringifyPKIXName(certs[i].Subject)); err != nil {
			return err
		}
		if err := writef("  Issuer: %s\n", certutil.StringifyPKIXName(certs[i].Issuer)); err != nil {
			return err
		}
		notBefore := certs[i].NotBefore.UTC().Format(time.RFC3339)
		notAfter := certs[i].NotAfter.UTC().Format(time.RFC3339)
		if err := writef("  NotBefore: %s\n", notBefore); err != nil {
			return err
		}
		if err := writef("  NotAfter: %s\n", notAfter); err != nil {
			return err
		}
		if err := writef("  KEY: %s\n", certutil.FormatKeyLabel(certs[i])); err != nil {
			return err
		}
		if err := writef("  DAYS: %d\n", certutil.DaysUntilExpiry(certs[i], now)); err != nil {
			return err
		}
		if labels := formatListLabels(certs[i], now); labels != "-" {
			if err := writef("  Labels: %s\n", labels); err != nil {
				return err
			}
		}

		if certs[i].IsCA {
			if err := writef("  IsCA: %t\n", certs[i].IsCA); err != nil {
				return err
			}
		}

		if names := certs[i].DNSNames; len(names) > 0 {
			if err := writef("  DNSNames:\n"); err != nil {
				return err
			}
			for _, name := range names {
				if err := writef("    %s\n", name); err != nil {
					return err
				}
			}
		}

		if emails := certs[i].EmailAddresses; len(emails) > 0 {
			if err := writef("  EmailAddresses:\n"); err != nil {
				return err
			}
			for _, email := range emails {
				if err := writef("    %s\n", email); err != nil {
					return err
				}
			}
		}

		if ips := certs[i].IPAddresses; len(ips) > 0 {
			if err := writef("  IPAddresses:\n"); err != nil {
				return err
			}
			for _, ip := range ips {
				if err := writef("    %s\n", ip); err != nil {
					return err
				}
			}
		}

		if domains := certs[i].PermittedDNSDomains; len(domains) > 0 {
			if err := writef("  PermittedDNSDomains:\n"); err != nil {
				return err
			}
			for _, domain := range domains {
				if err := writef("    %s\n", domain); err != nil {
					return err
				}
			}
		}

		if points := certs[i].CRLDistributionPoints; len(points) > 0 {
			if err := writef("  CRLDistributionPoints:\n"); err != nil {
				return err
			}
			for _, point := range points {
				if err := writef("    %s\n", point); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
