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

package ui

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func loadChromeRootCerts(t *testing.T) []*x509.Certificate {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, body = pem.Decode(body)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	return certs
}

type ccadbSample struct {
	name       string
	subjectC   string
	country    string
	ownerStart string
	focus      string
	countries  []string
}

// ccadbSamples are 10 CCADB roots from 10 different countries. QuoVadis,
// HARICA, and COMODO have a Subject C that differs from the CCADB country.
var ccadbSamples = map[string]ccadbSample{
	"55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066": {"Actalis Authentication Root CA", "IT", "IT", "Actalis", "Italy", []string{"IT"}},
	"2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41": {"TunTrust Root CA", "TN", "TN", "Agence Nationale", "Tunisia", []string{"TN"}},
	"657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305": {"certSIGN ROOT CA G2", "RO", "RO", "certSIGN", "Romania", []string{"RO"}},
	"513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6": {"Security Communication RootCA2", "JP", "JP", "SECOM", "Japan", []string{"JP"}},
	"88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265": {"NAVER Global Root Certification Authority", "KR", "KR", "NAVER", "South Korea", []string{"KR"}},
	"5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6": {"Hongkong Post Root CA 3", "HK", "HK", "Government of Hong Kong", "Hong Kong (SAR), China", []string{"HK"}},
	"e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703": {"CA Disig Root R2", "SK", "SK", "Disig", "Slovak Republic", []string{"SK"}},
	"8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdd240ea04daf58b47e1840": {"QuoVadis Root CA 2 G3", "BM", "US", "DigiCert", "USA, Global", []string{"US"}},
	"d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d": {"HARICA TLS RSA Root CA 2021", "GR", "-", "HARICA", "Global", nil},
	"52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234": {"COMODO RSA Certification Authority", "GB", "US,GB", "Sectigo", "USA, UK, Global", []string{"US", "GB"}},
}

// verboseTableOwnerCells are the OWNER cells that list -v prints for
// ccadbSamples, written out literally. Owners longer than 40 characters are
// shortened with a mid-ellipsis.
var verboseTableOwnerCells = map[string]string{
	"55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066": "Actalis",
	"2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41": "Agence Nation…Certification Electronique",
	"657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305": "certSIGN",
	"513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6": "SECOM Trust Systems Co., Ltd.",
	"88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265": "NAVER Cloud Trust Services",
	"5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6": "Government of…), Hongkong Post, Certizen",
	"e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703": "Disig, a.s.",
	"8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdd240ea04daf58b47e1840": "DigiCert",
	"d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d": "HARICA",
	"52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234": "Sectigo",
}

func sampleCerts(t *testing.T) map[string]*x509.Certificate {
	t.Helper()
	out := map[string]*x509.Certificate{}
	for _, c := range loadChromeRootCerts(t) {
		fp := strings.ToLower(hexSHA256(c))
		if _, ok := ccadbSamples[fp]; ok {
			out[fp] = c
		}
	}
	for fp := range ccadbSamples {
		if out[fp] == nil {
			t.Fatalf("sample root %s not found in chrome_root_store.pem", fp)
		}
	}
	return out
}

// TestVerboseTableCCADBColumns checks that list -v shows the Subject C and
// the CCADB country and owner for 10 sample roots from different countries.
func TestVerboseTableCCADBColumns(t *testing.T) {
	samples := sampleCerts(t)
	var certs []*x509.Certificate
	for _, c := range samples {
		certs = append(certs, c)
	}
	var buf bytes.Buffer
	p := tablePrinter{verbose: true, path: "roots.pem", now: time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)}
	if err := p.write(&buf, certs); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	headerIdx := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "SUBJECT ") {
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		t.Fatalf("no header:\n%s", out)
	}
	header := lines[headerIdx]
	cols := map[string]int{}
	for _, name := range []string{"SUBJECT-C", "COUNTRY", "OWNER", "LABELS"} {
		at := strings.Index(header, name)
		if at < 0 {
			t.Fatalf("header missing %s: %q", name, header)
		}
		cols[name] = at
	}
	if cols["SUBJECT-C"] >= cols["COUNTRY"] || cols["COUNTRY"] >= cols["OWNER"] || cols["OWNER"] >= cols["LABELS"] {
		t.Fatalf("unexpected column order: %q", header)
	}
	countries := map[string]bool{}
	differing := 0
	for name, s := range ccadbSamples {
		var row string
		for _, l := range lines[headerIdx+1:] {
			if strings.Contains(l, name) {
				row = l
				break
			}
		}
		if row == "" {
			t.Errorf("%s: row not found:\n%s", name, out)
			continue
		}
		cell := func(col, next string) string {
			end := cols[next]
			if end > len(row) {
				end = len(row)
			}
			start := cols[col]
			if start > len(row) {
				return ""
			}
			return strings.TrimSpace(row[start:end])
		}
		gotC := cell("SUBJECT-C", "COUNTRY")
		gotCountry := cell("COUNTRY", "OWNER")
		gotOwner := cell("OWNER", "LABELS")
		// Compare with the exact OWNER cell, which is shortened with a
		// mid-ellipsis when the owner is longer than the column cap.
		wantOwner, ok := verboseTableOwnerCells[name]
		if !ok {
			t.Fatalf("%s: no expected OWNER cell", name)
		}
		if gotC != s.subjectC || gotCountry != s.country || gotOwner != wantOwner {
			t.Errorf("%s: SUBJECT-C=%q COUNTRY=%q OWNER=%q, want %q %q %q", name, gotC, gotCountry, gotOwner, s.subjectC, s.country, wantOwner)
		}
		countries[s.subjectC] = true
		if s.country != s.subjectC {
			differing++
		}
	}
	if len(countries) < 10 {
		t.Errorf("samples cover %d countries, want 10", len(countries))
	}
	if differing < 3 {
		t.Errorf("only %d samples where Subject C differs from the CCADB country", differing)
	}
}

// TestJSONCCADBMetadata checks that list --format json includes the Subject C
// and the CCADB owner, Geographic Focus, and countries.
func TestJSONCCADBMetadata(t *testing.T) {
	samples := sampleCerts(t)
	var certs []*x509.Certificate
	for _, c := range samples {
		certs = append(certs, c)
	}
	var buf bytes.Buffer
	cfg := &Config{Format: "json", SourcePath: "roots.pem"}
	if err := (jsonPrinter{meta: Meta{Name: "file"}, cfg: cfg}).write(&buf, certs); err != nil {
		t.Fatal(err)
	}
	var rows []jsonCert
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil {
		t.Fatalf("json: %v\n%s", err, buf.String())
	}
	// Check the documented keys independently of the jsonCert struct tags.
	var rawRows []map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &rawRows); err != nil {
		t.Fatalf("json: %v\n%s", err, buf.String())
	}
	if len(rawRows) != len(certs) {
		t.Fatalf("json has %d rows, want %d", len(rawRows), len(certs))
	}
	for i, raw := range rawRows {
		for _, key := range []string{"subject_country", "ccadb_owner", "ccadb_geographic_focus", "ccadb_countries"} {
			if _, ok := raw[key]; !ok {
				t.Errorf("json row %d is missing key %q", i, key)
			}
		}
	}
	byName := map[string]jsonCert{}
	for _, r := range rows {
		byName[strings.ToLower(r.SHA256)] = r
	}
	for name, s := range ccadbSamples {
		r, ok := byName[name]
		if !ok {
			t.Errorf("%s: not in JSON output", name)
			continue
		}
		if r.SubjectCountry != s.subjectC || r.CCADBGeographicFocus != s.focus || !slices.Equal(r.CCADBCountries, s.countries) || !strings.HasPrefix(r.CCADBOwner, s.ownerStart) {
			t.Errorf("%s: subject_country=%q focus=%q countries=%v owner=%q", name, r.SubjectCountry, r.CCADBGeographicFocus, r.CCADBCountries, r.CCADBOwner)
		}
		if r.CCADBCountries == nil {
			t.Errorf("%s: ccadb_countries is null, want an array", name)
		}
	}
}

// TestNonVerboseTableHasNoCCADBColumns keeps the default table unchanged.
func TestNonVerboseTableHasNoCCADBColumns(t *testing.T) {
	var buf bytes.Buffer
	if err := (tablePrinter{}).write(&buf, loadChromeRootCerts(t)[:3]); err != nil {
		t.Fatal(err)
	}
	header := strings.SplitN(buf.String(), "\n", 2)[0]
	for _, name := range []string{"SUBJECT-C", "COUNTRY", "OWNER"} {
		if strings.Contains(header, name) {
			t.Errorf("non-verbose header has %s: %q", name, header)
		}
	}
}

func hexSHA256(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// certWithSubjectCountry returns a self-signed CA certificate whose Subject C
// is country.
func certWithSubjectCountry(t *testing.T, cn, country string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: cn, Country: []string{country}},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestSubjectCountryControlWhitespace checks that control whitespace in
// Subject C does not split a verbose table row, while tsv escapes it and
// JSON encodes the value as-is.
func TestSubjectCountryControlWhitespace(t *testing.T) {
	const country = "US\nZZ\tYY\rXX"
	cert := certWithSubjectCountry(t, "control-country", country)
	if got := strings.Join(cert.Subject.Country, ","); got != country {
		t.Fatalf("parsed Subject C = %q, want %q", got, country)
	}
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	var table bytes.Buffer
	if err := (tablePrinter{verbose: true, path: "roots.pem", now: now}).write(&table, []*x509.Certificate{cert}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(table.String(), "\n"), "\n")
	// PATH line, header, and one certificate row.
	if len(lines) != 3 {
		t.Errorf("verbose table has %d lines, want 3:\n%q", len(lines), table.String())
	}
	if !strings.Contains(table.String(), "US ZZ YY XX") {
		t.Errorf("verbose table SUBJECT-C not normalized:\n%q", table.String())
	}

	var tsv bytes.Buffer
	if err := (tsvPrinter{tablePrinter{verbose: true, path: "roots.pem", now: now}}).write(&tsv, []*x509.Certificate{cert}); err != nil {
		t.Fatal(err)
	}
	tsvLines := strings.Split(strings.TrimSuffix(tsv.String(), "\n"), "\n")
	if len(tsvLines) != 2 {
		t.Errorf("verbose tsv has %d lines, want 2:\n%q", len(tsvLines), tsv.String())
	}
	if !strings.Contains(tsv.String(), `US\nZZ\tYY\rXX`) {
		t.Errorf("verbose tsv SUBJECT-C not escaped:\n%q", tsv.String())
	}

	var js bytes.Buffer
	cfg := &Config{Format: "json", SourcePath: "roots.pem"}
	if err := (jsonPrinter{meta: Meta{Name: "file"}, cfg: cfg, now: now}).write(&js, []*x509.Certificate{cert}); err != nil {
		t.Fatal(err)
	}
	var rows []jsonCert
	if err := json.Unmarshal(js.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].SubjectCountry != country {
		t.Errorf("json subject_country = %q, want %q", rows[0].SubjectCountry, country)
	}
}

// longOwnerSample is a CCADB root whose owner is longer than the verbose
// table OWNER cap. short is the OWNER cell list -v prints, written out
// literally rather than computed with the renderer's truncation helper.
type longOwnerSample struct {
	full  string
	short string
}

// longOwnerSamples are CCADB roots whose owner is longer than the verbose
// table OWNER cap.
var longOwnerSamples = map[string]longOwnerSample{
	"bfff8fd04433487d6a8aa60c1a29767a9fc2bbb05e420f713a13b992891d3893": {"Global Digital Cybersecurity Authority Co., Ltd. (Formerly Guang Dong Certificate Authority (GDCA))", "Global Digita…tificate Authority (GDCA))"},
	"9a6ec012e1a7da9dbe34194d478ad7c0db1822fb071df12981496ed104384113": {"Government of Spain, Autoritat de Certificació de la Comunitat Valenciana (ACCV)", "Government of…omunitat Valenciana (ACCV)"},
	"5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6": {"Government of Hong Kong (SAR), Hongkong Post, Certizen", "Government of…), Hongkong Post, Certizen"},
}

// TestVerboseTableOwnerColumnWidth checks that list -v caps OWNER at
// verboseOwnerTableWidth with a mid-ellipsis, so the column is not padded to
// the longest owner, while list --format tsv -v and JSON keep the full owner.
func TestVerboseTableOwnerColumnWidth(t *testing.T) {
	if verboseOwnerTableWidth != 40 {
		t.Fatalf("verboseOwnerTableWidth = %d, want 40", verboseOwnerTableWidth)
	}
	certs := loadChromeRootCerts(t)
	found := map[string]bool{}
	for _, c := range certs {
		fp := strings.ToLower(hexSHA256(c))
		if _, ok := longOwnerSamples[fp]; ok {
			found[fp] = true
		}
	}
	for fp := range longOwnerSamples {
		if !found[fp] {
			t.Fatalf("sample root %s not found in chrome_root_store.pem", fp)
		}
	}
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	var table bytes.Buffer
	if err := (tablePrinter{verbose: true, path: "roots.pem", now: now}).write(&table, slices.Clone(certs)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(table.String(), "\n"), "\n")
	headerIdx := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "SUBJECT ") {
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		t.Fatalf("no header:\n%s", table.String())
	}
	headerLine := lines[headerIdx]
	ownerAt := utf8.RuneCountInString(headerLine[:strings.Index(headerLine, "OWNER")])
	labelsAt := utf8.RuneCountInString(headerLine[:strings.Index(headerLine, "LABELS")])
	if ownerWidth := labelsAt - ownerAt - 2; ownerWidth > verboseOwnerTableWidth {
		t.Errorf("OWNER column is %d wide, want at most %d: %q", ownerWidth, verboseOwnerTableWidth, headerLine)
	}
	truncated := 0
	for _, l := range lines[headerIdx+1:] {
		row := []rune(l)
		if ownerAt >= len(row) {
			continue
		}
		end := labelsAt
		if end > len(row) {
			end = len(row)
		}
		owner := strings.TrimSpace(string(row[ownerAt:end]))
		if n := utf8.RuneCountInString(owner); n > verboseOwnerTableWidth {
			t.Errorf("OWNER cell %q is %d wide, want at most %d", owner, n, verboseOwnerTableWidth)
		}
		if strings.Contains(owner, "…") {
			truncated++
		}
	}
	if truncated == 0 {
		t.Errorf("no OWNER cell was shortened:\n%s", table.String())
	}
	for _, sample := range longOwnerSamples {
		if strings.Contains(table.String(), sample.full) {
			t.Errorf("verbose table prints the full long owner %q", sample.full)
		}
		if !strings.Contains(table.String(), sample.short) {
			t.Errorf("verbose table missing shortened owner %q", sample.short)
		}
	}
	// A short owner is printed in full.
	if !strings.Contains(table.String(), "Google Trust Services LLC") {
		t.Errorf("verbose table missing short owner Google Trust Services LLC")
	}

	var tsv bytes.Buffer
	if err := (tsvPrinter{tablePrinter{verbose: true, path: "roots.pem", now: now}}).write(&tsv, slices.Clone(certs)); err != nil {
		t.Fatal(err)
	}
	var js bytes.Buffer
	cfg := &Config{Format: "json", SourcePath: "roots.pem"}
	if err := (jsonPrinter{meta: Meta{Name: "file"}, cfg: cfg, now: now}).write(&js, slices.Clone(certs)); err != nil {
		t.Fatal(err)
	}
	for _, sample := range longOwnerSamples {
		if !strings.Contains(tsv.String(), "\t"+sample.full+"\t") {
			t.Errorf("verbose tsv missing full owner %q", sample.full)
		}
		if !strings.Contains(js.String(), sample.full) {
			t.Errorf("json missing full owner %q", sample.full)
		}
	}
}
