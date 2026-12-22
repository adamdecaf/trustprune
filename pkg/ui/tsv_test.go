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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func writeTSVForTest(t *testing.T, p tsvPrinter, certs []*x509.Certificate) [][]string {
	t.Helper()
	var buf bytes.Buffer
	if err := p.write(&buf, certs); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "  ") {
		t.Errorf("tsv output has padding spaces:\n%q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	rows := make([][]string, len(lines))
	for i, line := range lines {
		rows[i] = strings.Split(line, "\t")
	}
	return rows
}

func TestTSVPrinterHeaderAndRows(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	a := mustTestCertWithExpiry(t, "alpha", now.Add(300*24*time.Hour))
	b := mustTestCertWithExpiry(t, "Beta", now.Add(30*24*time.Hour))
	rows := writeTSVForTest(t, tsvPrinter{tablePrinter{now: now}}, []*x509.Certificate{b, a})

	if len(rows) != 3 {
		t.Fatalf("want header and 2 rows, got %d: %q", len(rows), rows)
	}
	wantHeader := "SUBJECT\tISSUER\tKEY\tDAYS\tSHA256-FINGERPRINT\tLABELS"
	if got := strings.Join(rows[0], "\t"); got != wantHeader {
		t.Errorf("header = %q, want %q", got, wantHeader)
	}
	// Sorted like the table: case-insensitive subject.
	for i, c := range []*x509.Certificate{a, b} {
		row := rows[i+1]
		if len(row) != 6 {
			t.Fatalf("row %d has %d fields: %q", i, len(row), row)
		}
		if want := certutil.StringifyPKIXName(c.Subject); row[0] != want {
			t.Errorf("row %d SUBJECT = %q, want %q", i, row[0], want)
		}
		if row[1] != "=" {
			t.Errorf("row %d ISSUER = %q, want =", i, row[1])
		}
		if row[4] != certutil.GetHexSHA256Fingerprint(*c) {
			t.Errorf("row %d SHA256-FINGERPRINT = %q, want full %q", i, row[4], certutil.GetHexSHA256Fingerprint(*c))
		}
	}
	// DAYS matches the default (non-verbose) table.
	var table bytes.Buffer
	if err := (tablePrinter{now: now}).write(&table, []*x509.Certificate{b}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "  30!  ") {
		t.Fatalf("table DAYS is not 30!:\n%s", table.String())
	}
	if rows[2][3] != "30!" {
		t.Errorf("DAYS = %q, want %q as in the default table", rows[2][3], "30!")
	}
}

func TestTSVPrinterFullUntruncatedValues(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	long := "A Very Long Certificate Authority Name That Exceeds The Forty Character Table Limit - G2"
	c := mustTestCertWithExpiry(t, long, now.Add(300*24*time.Hour))
	rows := writeTSVForTest(t, tsvPrinter{tablePrinter{now: now}}, []*x509.Certificate{c})
	if len(rows) != 2 {
		t.Fatalf("want header and 1 row, got %d", len(rows))
	}
	if want := certutil.StringifyPKIXName(c.Subject); rows[1][0] != want {
		t.Errorf("SUBJECT = %q, want full %q", rows[1][0], want)
	}
	fp := certutil.GetHexSHA256Fingerprint(*c)
	if rows[1][4] != fp || len(rows[1][4]) != 64 {
		t.Errorf("SHA256-FINGERPRINT = %q, want full %q", rows[1][4], fp)
	}
	// The default table still truncates.
	full := certutil.StringifyPKIXName(c.Subject)
	if got := FormatTableName(full, false); got == full {
		t.Fatal("test subject is not long enough to be truncated by the table")
	}
}

func TestEscapeTSVField(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain", "plain"},
		{`back\slash`, `back\\slash`},
		{"tab\there", `tab\there`},
		{"new\nline", `new\nline`},
		{"cr\rhere", `cr\rhere`},
		{"lit\\teral\ttab", `lit\\teral\ttab`},
		{"\\t", `\\t`},
	} {
		if got := escapeTSVField(tc.in); got != tc.want {
			t.Errorf("escapeTSVField(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTSVPrinterEscapesPath(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	a := mustTestCertWithExpiry(t, "alpha", now.Add(300*24*time.Hour))
	b := mustTestCertWithExpiry(t, "beta", now.Add(300*24*time.Hour))
	p := tsvPrinter{tablePrinter{verbose: true, now: now, paths: []string{"/ca\\dir/a\tb.pem", "/x\ny\rz.pem"}}}
	rows := writeTSVForTest(t, p, []*x509.Certificate{a, b})
	if len(rows) != 3 {
		t.Fatalf("want header and 2 rows on separate lines, got %d lines: %q", len(rows), rows)
	}
	pathCol := -1
	for i, h := range rows[0] {
		if h == "PATH" {
			pathCol = i
		}
	}
	if pathCol < 0 {
		t.Fatalf("no PATH column: %q", rows[0])
	}
	want := []string{`/ca\\dir/a\tb.pem`, `/x\ny\rz.pem`}
	for i := range want {
		if got := rows[i+1][pathCol]; got != want[i] {
			t.Errorf("row %d PATH = %q, want %q", i, got, want[i])
		}
	}
}

func TestTSVPrinterVerboseKeepsPathColumn(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	a := mustTestCertWithExpiry(t, "alpha", now.Add(300*24*time.Hour))
	b := mustTestCertWithExpiry(t, "beta", now.Add(300*24*time.Hour))
	// Same path for every row: the table would hoist it, tsv keeps the column.
	p := tsvPrinter{tablePrinter{verbose: true, now: now, path: "/etc/ssl/certs/ca.pem"}}
	rows := writeTSVForTest(t, p, []*x509.Certificate{a, b})
	if len(rows) != 3 {
		t.Fatalf("want header and 2 rows, got %d lines: %q", len(rows), rows)
	}
	wantHeader := "SUBJECT\tISSUER\tKEY\tDAYS\tSHA256-FINGERPRINT\tSERIAL\tPATH\tNOT-BEFORE\tNOT-AFTER\tSUBJECT-C\tCOUNTRY\tOWNER\tLABELS"
	if got := strings.Join(rows[0], "\t"); got != wantHeader {
		t.Errorf("header = %q, want %q", got, wantHeader)
	}
	for i, row := range rows[1:] {
		if len(row) != 13 {
			t.Fatalf("row %d has %d fields: %q", i, len(row), row)
		}
		if row[6] != "/etc/ssl/certs/ca.pem" {
			t.Errorf("row %d PATH = %q", i, row[6])
		}
	}
}

func TestTSVCountPrintsPlainNumber(t *testing.T) {
	out := filepath.Join(t.TempDir(), "count.txt")
	if err := WriteCount(&Config{Format: "tsv", Outfile: out}, 3); err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- output path under t.TempDir
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "3\n" {
		t.Errorf("--count --format tsv = %q, want %q", got, "3\n")
	}
}

func TestTSVPrinterKeepsTabInName(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	c := mustTestCertWithExpiry(t, "A\tB", now.Add(300*24*time.Hour))
	rows := writeTSVForTest(t, tsvPrinter{tablePrinter{now: now}}, []*x509.Certificate{c})
	if len(rows) != 2 {
		t.Fatalf("want header and 1 row, got %d lines: %q", len(rows), rows)
	}
	if len(rows[1]) != 6 {
		t.Fatalf("row has %d fields, a raw tab in the name would add one: %q", len(rows[1]), rows[1])
	}
	if rows[1][0] != `A\tB` {
		t.Errorf("SUBJECT = %q, want %q", rows[1][0], `A\tB`)
	}
	// The default table still turns the tab into a space.
	var table bytes.Buffer
	if err := (tablePrinter{now: now}).write(&table, []*x509.Certificate{c}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "A B") {
		t.Errorf("table output changed for a CN with a tab:\n%s", table.String())
	}
}

func TestCleanTSVName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"A\tB", "A\tB"},
		{"A\nB\rC", "A\nB\rC"},
		{"A  B", "A B"},
		{"A\fB\vC", "A B C"},
	} {
		if got := cleanTSVName(tc.in); got != tc.want {
			t.Errorf("cleanTSVName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// failAfterWriter accepts up to limit bytes, then fails with err.
type failAfterWriter struct {
	limit   int
	written int
	err     error
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.written+len(p) > w.limit {
		n := w.limit - w.written
		if n < 0 {
			n = 0
		}
		w.written += n
		return n, w.err
	}
	w.written += len(p)
	return len(p), nil
}

func TestTSVPrinterReturnsWriterError(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	c := mustTestCertWithExpiry(t, "alpha", now.Add(300*24*time.Hour))
	sentinel := errors.New("write failed")
	for _, tc := range []struct {
		name  string
		limit int
	}{
		{"immediate", 0},
		{"after partial write", 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &failAfterWriter{limit: tc.limit, err: sentinel}
			err := (tsvPrinter{tablePrinter{now: now}}).write(w, []*x509.Certificate{c})
			if !errors.Is(err, sentinel) {
				t.Fatalf("write error = %v, want %v", err, sentinel)
			}
			if tc.limit > 0 && w.written == 0 {
				t.Fatal("expected a partial write before the error")
			}
		})
	}
}
