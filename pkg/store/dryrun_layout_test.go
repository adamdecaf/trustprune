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
