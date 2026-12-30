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
	"crypto/x509/pkix"
	"io"
	"regexp"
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
	p.tsvNames = true
	orderCertsAndPaths(certs, p.paths)

	headers := []string{"SUBJECT", "ISSUER", "KEY", "DAYS", "SHA256-FINGERPRINT", "LABELS"}
	if p.verbose {
		headers = append(headers[:5], "SERIAL", "PATH", "NOT-BEFORE", "NOT-AFTER", "SUBJECT-C", "COUNTRY", "OWNER", "LABELS")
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

// tsvName picks the same part of a PKIX name as certutil.StringifyPKIXName,
// but cleans it with cleanTSVName so tabs, newlines, and carriage returns in
// the name are kept and can be backslash-escaped. Other formats are unchanged.
func tsvName(name pkix.Name) string {
	out := ""
	if len(name.OrganizationalUnit) > 0 {
		org := strings.Join(name.Organization, " ")
		if org == "" {
			out = name.OrganizationalUnit[0]
		} else {
			out = org + ", " + name.OrganizationalUnit[0]
		}
	}
	if out == "" {
		out = strings.Join(name.Organization, " ")
	}
	for i := range name.Names {
		if name.Names[i].Type.Equal(oidCommonName) {
			if s, ok := name.Names[i].Value.(string); ok {
				return cleanTSVName(s)
			}
		}
	}
	return cleanTSVName(out)
}

var (
	oidCommonName   = []int{2, 5, 4, 3}
	tsvSpaceRuns    = regexp.MustCompile(` {1,}`)
	tsvOtherControl = strings.NewReplacer("\f", " ", "\v", " ")
)

// cleanTSVName is certutil's PKIX name cleaning without the step that turns
// tabs, newlines, and carriage returns into spaces. Form feeds and vertical
// tabs still become spaces, and runs of spaces still collapse to one space.
func cleanTSVName(name string) string {
	name = tsvOtherControl.Replace(name)
	return tsvSpaceRuns.ReplaceAllString(name, " ")
}
