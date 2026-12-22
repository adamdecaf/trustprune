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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
		if gotC != s.subjectC || gotCountry != s.country || !strings.HasPrefix(gotOwner, s.ownerStart) {
			t.Errorf("%s: SUBJECT-C=%q COUNTRY=%q OWNER=%q, want %q %q %q...", name, gotC, gotCountry, gotOwner, s.subjectC, s.country, s.ownerStart)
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
