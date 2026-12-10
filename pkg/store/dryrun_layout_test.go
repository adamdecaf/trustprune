package store

import (
	"bytes"
	"crypto/x509"
	"sort"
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

func TestVerbosePlanTableCollapsesNoteWhitespace(t *testing.T) {
	c := mintAllowlistTestCA(t, "Spaced Path CA", 73)
	details := []dryRunDetail{
		dryRunCertLine("remove "+formatCertLine(c)+" from /etc/ssl/two  spaces\nand\ta newline.pem", c),
	}
	var buf bytes.Buffer
	writeVerbosePlanTable(&buf, nil, []*x509.Certificate{c}, nil, details, allowlist.Allowlist{})
	out := buf.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("table should be a header and one row, got %d lines:\n%q", len(lines), out)
	}
	if !strings.HasPrefix(lines[1], "remove from /etc/ssl/two spaces and a newline.pem  ") {
		t.Fatalf("ACTION note whitespace not collapsed:\n%q", out)
	}
}
