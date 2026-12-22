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

package store

import (
	"bytes"
	"crypto/x509"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/ui"
)

// formatVerbosePlanTableForTest builds the expected verbose allowlist dry-run
// table: one ACTION/SUBJECT/SHA256/REASON table with kept certificates as
// "keep" and removed certificates as "remove", sorted like list, with
// SUBJECT capped at the list width.
func formatVerbosePlanTableForTest(kept, removed []*x509.Certificate, al allowlist.Allowlist) string {
	type row struct {
		cert   *x509.Certificate
		action string
	}
	var rows []row
	for _, c := range kept {
		rows = append(rows, row{c, "keep"})
	}
	for _, c := range removed {
		rows = append(rows, row{c, "remove"})
	}
	sort.SliceStable(rows, func(i, j int) bool { return certutil.Less(rows[i].cert, rows[j].cert) })
	cells := make([][]string, 0, len(rows))
	for _, r := range rows {
		reason := ""
		if r.action != "keep" {
			reason = allowlist.JoinLabels(RemoveReasons(r.cert, al))
		}
		cells = append(cells, []string{r.action, ui.TruncateTableColumn(certutil.StringifyPKIXName(r.cert.Subject)), certutil.GetHexSHA256Fingerprint(*r.cert), reason})
	}
	table := alignColumns([]string{"ACTION", "SUBJECT", "SHA256", "REASON"}, cells)
	lines := strings.Split(strings.TrimSuffix(table, "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestVerbosePlanTableNotesAndSubjectCap(t *testing.T) {
	long := mintAllowlistTestCA(t, "A Very Long Certification Authority Name That Exceeds Forty Characters - G2", 61)
	short := mintAllowlistTestCA(t, "Short CA", 62)
	details := []dryRunDetail{
		dryRunCertLine("remove "+formatCertLine(long)+" from /etc/ssl/certs/long.pem", long),
		dryRunCertLine("distrust "+formatCertLine(short)+" (nick short)", short),
	}
	var buf bytes.Buffer
	writeVerbosePlanTable(&buf, nil, []*x509.Certificate{long, short}, nil, details, allowlist.Allowlist{})
	out := buf.String()
	if !strings.Contains(out, "remove from /etc/ssl/certs/long.pem") {
		t.Errorf("missing action note:\n%s", out)
	}
	if !strings.Contains(out, "distrust (nick short)") {
		t.Errorf("missing nick note:\n%s", out)
	}
	if strings.Contains(out, "A Very Long Certification Authority Name That Exceeds Forty Characters - G2") {
		t.Errorf("long subject not capped:\n%s", out)
	}
	if !strings.Contains(out, "…") || !strings.Contains(out, "- G2") {
		t.Errorf("capped subject should keep a mid-ellipsis and the suffix:\n%s", out)
	}
}

func TestVerbosePlanTableAllKept(t *testing.T) {
	a := mintAllowlistTestCA(t, "Kept A", 71)
	b := mintAllowlistTestCA(t, "Kept B", 72)
	t.Cleanup(func() {
		SetDryRunOutput(nil)
		SetDryRunVerbose(false)
	})
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRunVerbose(true)
	// Every certificate is kept, so there are no removal detail lines.
	reportAllowlistDryRun("certifi", "/b", []*x509.Certificate{a, b}, nil, nil, nil, nil, nil, 0, nil, allowlist.Allowlist{})
	out := buf.String()
	if !strings.Contains(out, "ACTION  SUBJECT") || !strings.Contains(out, "REASON") {
		t.Fatalf("verbose all-kept plan should use the ACTION SUBJECT SHA256 REASON table:\n%s", out)
	}
	if strings.Contains(out, "Kept:\n") {
		t.Fatalf("verbose all-kept plan still uses the separate Kept table:\n%s", out)
	}
	keeps := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "keep ") {
			keeps++
		}
	}
	if keeps != 2 {
		t.Fatalf("keep rows = %d, want 2:\n%s", keeps, out)
	}

	// Without -v the default Kept table is unchanged.
	buf.Reset()
	SetDryRunVerbose(false)
	reportAllowlistDryRun("certifi", "/b", []*x509.Certificate{a, b}, nil, nil, nil, nil, nil, 0, nil, allowlist.Allowlist{})
	if !strings.Contains(buf.String(), "Kept:\nSUBJECT") {
		t.Fatalf("default plan should keep the Kept table:\n%s", buf.String())
	}
}

func TestVerbosePlanTableQuotesNoteWhitespace(t *testing.T) {
	c := mintAllowlistTestCA(t, "Spaced Path CA", 73)
	path := "/etc/ssl/two  spaces\nand\ta newline.pem "
	details := []dryRunDetail{
		dryRunCertLine("remove "+formatCertLine(c)+" from "+path, c),
	}
	var buf bytes.Buffer
	writeVerbosePlanTable(&buf, nil, []*x509.Certificate{c}, nil, details, allowlist.Allowlist{})
	out := buf.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("table should be a header and one row, got %d lines:\n%q", len(lines), out)
	}
	header, row := lines[0], lines[1]
	// Columns line up: SUBJECT and SHA256 start where the header labels start.
	for _, col := range []string{"SUBJECT", "SHA256"} {
		want := strings.Index(header, col)
		got := strings.Index(row, "Spaced Path CA")
		if col == "SHA256" {
			got = strings.Index(row, certutil.GetHexSHA256Fingerprint(*c))
		}
		if got != want {
			t.Errorf("%s column starts at %d, header at %d:\n%q\n%q", col, got, want, header, row)
		}
	}
	// Split the row on the real column separator, two or more spaces.
	cells := regexp.MustCompile(` {2,}`).Split(strings.TrimRight(row, " "), -1)
	if len(cells) != 4 {
		t.Fatalf("row should split into ACTION, SUBJECT, SHA256, REASON, got %d cells %q", len(cells), cells)
	}
	if cells[1] != "Spaced Path CA" {
		t.Errorf("SUBJECT cell = %q, want %q", cells[1], "Spaced Path CA")
	}
	if cells[2] != certutil.GetHexSHA256Fingerprint(*c) {
		t.Errorf("SHA256 cell = %q, want %q", cells[2], certutil.GetHexSHA256Fingerprint(*c))
	}
	if cells[3] != "not in allowlist" {
		t.Errorf("REASON cell = %q, want %q", cells[3], "not in allowlist")
	}
	// The quoted path in the ACTION cell gives back the exact original path.
	i := strings.Index(cells[0], "from ")
	if i < 0 {
		t.Fatalf("no path note in ACTION cell %q", cells[0])
	}
	quoted, ok := leadingQuotedString(cells[0][i+len("from "):])
	if !ok {
		t.Fatalf("no quoted path after \"from \" in ACTION cell %q", cells[0])
	}
	if !strings.Contains(quoted, `\x20\x20`) {
		t.Errorf("quoted path should write repeated spaces as \\x20: %q", quoted)
	}
	got, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatalf("ACTION path %q is not a quoted string: %v", quoted, err)
	}
	if got != path {
		t.Fatalf("recovered path %q, want %q", got, path)
	}
}

func TestQuoteActionNoteLeavesOrdinaryValuesAlone(t *testing.T) {
	for _, note := range []string{
		"from /etc/ssl/certs/ca.pem",
		"from /etc/ssl/one space.pem",
		"(alias myalias)",
		"(nick nick1)",
	} {
		if got := quoteActionNote(note); got != note {
			t.Errorf("quoteActionNote(%q) = %q, want unchanged", note, got)
		}
	}
	for _, tc := range []struct{ note, want string }{
		{"from /p/two  spaces", `from "/p/two\x20\x20spaces"`},
		{"from /p/trailing ", `from "/p/trailing\x20"`},
		{"from  /p/leading", `from "\x20/p/leading"`},
		{"(alias a\nb)", `(alias "a\nb")`},
	} {
		if got := quoteActionNote(tc.note); got != tc.want {
			t.Errorf("quoteActionNote(%q) = %q, want %q", tc.note, got, tc.want)
		}
	}
}

// leadingQuotedString returns the Go-quoted string literal at the start of
// s, including its quotes.
func leadingQuotedString(s string) (string, bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", false
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[:i+1], true
		}
	}
	return "", false
}

func TestQuoteActionNoteDistinguishesLeadingQuote(t *testing.T) {
	spaced := quoteActionNote("(nick a  b)")
	literal := quoteActionNote(`(nick "a\x20\x20b")`)
	if spaced == literal {
		t.Errorf("nick a  b and literal \"a\\x20\\x20b\" both render as %q", spaced)
	}
	for _, tc := range []struct{ note, rendered, want string }{
		{"(nick a  b)", spaced, "a  b"},
		{`(nick "a\x20\x20b")`, literal, `"a\x20\x20b"`},
	} {
		if !strings.HasPrefix(tc.rendered, "(nick ") || !strings.HasSuffix(tc.rendered, ")") {
			t.Fatalf("%q rendered as %q", tc.note, tc.rendered)
		}
		quoted := tc.rendered[len("(nick ") : len(tc.rendered)-1]
		got, err := strconv.Unquote(quoted)
		if err != nil {
			t.Errorf("%q rendered as %q, which is not quoted: %v", tc.note, tc.rendered, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%q rendered as %q, unquotes to %q, want %q", tc.note, tc.rendered, got, tc.want)
		}
	}
	if got := quoteActionNote("(nick myalias)"); got != "(nick myalias)" {
		t.Errorf("myalias should stay unquoted, got %q", got)
	}
}
