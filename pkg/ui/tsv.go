// Copyright 2018 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ui

import (
	"crypto/x509"
	"io"
	"strings"
	"time"
)

// tsvPrinter writes the list table as tab-separated values: a header and one
// row per certificate, with columns separated by a single tab and no padding.
// It has the same columns as the table format, but SUBJECT, ISSUER, and
// SHA256-FINGERPRINT are always printed in full. With -v it adds the verbose
// columns and always keeps the PATH column, so every line has the same number
// of fields. Fields are escaped with backslashes (see escapeTSVField).
type tsvPrinter struct {
	tablePrinter
}

func (tsvPrinter) close() {}

func (p tsvPrinter) write(w io.Writer, certs []*x509.Certificate) error {
	now := p.now
	if now.IsZero() {
		now = time.Now()
	}
	p.fullValues = true
	orderCertsAndPaths(certs, p.paths)

	headers := []string{"SUBJECT", "ISSUER", "KEY", "DAYS", "SHA256-FINGERPRINT", "LABELS"}
	if p.verbose {
		headers = append(headers[:5], "SERIAL", "PATH", "NOT-BEFORE", "NOT-AFTER", "LABELS")
	}

	var b strings.Builder
	writeTSVRow(&b, headers)
	for i := range certs {
		writeTSVRow(&b, p.tableCells(certs[i], now, i))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeTSVRow(b *strings.Builder, cells []string) {
	for i, cell := range cells {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(escapeTSVField(cell))
	}
	b.WriteByte('\n')
}

// escapeTSVField backslash-escapes a TSV field: a backslash becomes \\, a tab
// \t, a newline \n, and a carriage return \r. The result has no raw tabs or
// line breaks, so each certificate stays on one line.
func escapeTSVField(s string) string {
	if !strings.ContainsAny(s, "\\\t\n\r") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
