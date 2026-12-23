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

package allowlist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countrySourceSample struct {
	name     string
	subjectC string
	// ccadb lists the countries named in the CCADB Geographic Focus.
	ccadb []string
}

// countrySourceSamples are 10 CCADB roots from 10 different countries.
// QuoVadis, HARICA, and COMODO have a Subject C that differs from the CCADB
// countries.
var countrySourceSamples = map[string]countrySourceSample{
	"55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066": {"Actalis Authentication Root CA", "IT", []string{"IT"}},
	"2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41": {"TunTrust Root CA", "TN", []string{"TN"}},
	"657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305": {"certSIGN ROOT CA G2", "RO", []string{"RO"}},
	"513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6": {"Security Communication RootCA2", "JP", []string{"JP"}},
	"88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265": {"NAVER Global Root Certification Authority", "KR", []string{"KR"}},
	"5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6": {"Hongkong Post Root CA 3", "HK", []string{"HK"}},
	"e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703": {"CA Disig Root R2", "SK", []string{"SK"}},
	"8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdd240ea04daf58b47e1840": {"QuoVadis Root CA 2 G3", "BM", []string{"US"}},
	"d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d": {"HARICA TLS RSA Root CA 2021", "GR", nil},
	"52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234": {"COMODO RSA Certification Authority", "GB", []string{"US", "GB"}},
}

func loadCountrySourceSamples(t *testing.T) map[string]*x509.Certificate {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*x509.Certificate{}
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
		sum := sha256.Sum256(c.Raw)
		fp := hex.EncodeToString(sum[:])
		if _, ok := countrySourceSamples[fp]; ok {
			out[fp] = c
		}
	}
	for fp := range countrySourceSamples {
		if out[fp] == nil {
			t.Fatalf("sample root %s not found in chrome_root_store.pem", fp)
		}
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// TestCountrySourceSamples checks that, for 10 roots from different
// countries, countries matches the Subject C by default and with
// country-source subject, and the CCADB countries with country-source ccadb.
func TestCountrySourceSamples(t *testing.T) {
	certs := loadCountrySourceSamples(t)
	subjectCountries := map[string]bool{}
	differing := 0
	for fp, s := range countrySourceSamples {
		subjectCountries[s.subjectC] = true
		if strings.Join(s.ccadb, ",") != s.subjectC {
			differing++
		}
		cert := certs[fp]
		if got := strings.Join(cert.Subject.Country, ","); got != s.subjectC {
			t.Fatalf("%s: Subject C %q, want %q", s.name, got, s.subjectC)
		}
	}
	if len(subjectCountries) < 10 {
		t.Errorf("samples cover %d Subject C values, want 10", len(subjectCountries))
	}
	if differing < 3 {
		t.Errorf("only %d samples where Subject C differs from the CCADB countries", differing)
	}

	codes := []string{"IT", "TN", "RO", "JP", "KR", "HK", "SK", "BM", "GR", "GB", "US"}
	for _, source := range []string{"", "subject", "SUBJECT", " ccadb ", "ccadb", "CCADB"} {
		al, err := FromBytes([]byte("countries: [IT, TN, RO, JP, KR, HK, SK, BM, GR, GB, US]\ncountry-source: \"" + source + "\"\n"))
		if source == "" {
			al, err = FromBytes([]byte("countries: [IT, TN, RO, JP, KR, HK, SK, BM, GR, GB, US]\n"))
		}
		if err != nil {
			t.Fatalf("country-source %q: %v", source, err)
		}
		ccadbMode := strings.EqualFold(strings.TrimSpace(source), CountrySourceCCADB)
		for _, code := range codes {
			one := al
			one.Countries = []string{strings.ToLower(code)}
			for fp, s := range countrySourceSamples {
				want := strings.EqualFold(s.subjectC, code)
				if ccadbMode {
					want = containsFold(s.ccadb, code)
				}
				if got := one.Named(certs[fp]); got != want {
					t.Errorf("country-source %q, countries [%s], %s: Named=%v, want %v", source, code, s.name, got, want)
				}
			}
		}
	}
}

// TestCountrySourceParsing checks country-source in YAML and JSON files.
func TestCountrySourceParsing(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{"countries:\n  - US\n", ""},
		{"{\"Countries\": [\"US\"]}", ""},
		{"countries: [US]\ncountry-source: subject\n", "subject"},
		{"countries: [US]\ncountry-source: ccadb\n", "ccadb"},
		{"{\"Countries\": [\"US\"], \"country-source\": \"ccadb\"}", "ccadb"},
		{"countries: [US]\ncountry-source: \"\"\n", ""},
	} {
		al, err := FromBytes([]byte(tc.body))
		if err != nil {
			t.Errorf("%q: %v", tc.body, err)
			continue
		}
		if al.CountrySource != tc.want {
			t.Errorf("%q: CountrySource=%q, want %q", tc.body, al.CountrySource, tc.want)
		}
	}
	for _, body := range []string{
		"countries: [US]\ncountry-source: owner\n",
		"countries: [US]\ncountry-source: ccad\n",
		"{\"Countries\": [\"US\"], \"country-source\": \"CCADB owner\"}",
	} {
		_, err := FromBytes([]byte(body))
		if err == nil {
			t.Errorf("%q: want error for invalid country-source", body)
			continue
		}
		if !strings.Contains(err.Error(), "country-source") || !strings.Contains(err.Error(), "want \"ccadb\" or \"subject\"") {
			t.Errorf("%q: error %q does not explain country-source", body, err)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.yaml")
	if err := os.WriteFile(path, []byte("countries: [US]\ncountry-source: geoip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromFile(path); err == nil || !strings.Contains(err.Error(), path+": country-source \"geoip\"") {
		t.Errorf("FromFile error = %v, want path and country-source", err)
	}
}

func selfSignedCountryCert(t *testing.T, country string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Private Root", Country: []string{country}},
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

// TestCountrySourceNotInCCADB checks a certificate that is not in the CCADB
// table: country-source subject matches its Subject C, and country-source
// ccadb does not match it by country, but a fingerprint still names it.
func TestCountrySourceNotInCCADB(t *testing.T) {
	cert := selfSignedCountryCert(t, "US")
	subject := Allowlist{Countries: []string{"US"}}
	ccadbMode := Allowlist{Countries: []string{"US"}, CountrySource: "ccadb"}
	if !subject.Named(cert) {
		t.Error("subject source should match Subject C=US")
	}
	if ccadbMode.Named(cert) {
		t.Error("ccadb source should not match a certificate that is not in CCADB")
	}
	sum := sha256.Sum256(cert.Raw)
	ccadbMode.Fingerprints = []string{hex.EncodeToString(sum[:])}
	if !ccadbMode.Named(cert) {
		t.Error("fingerprint should name a certificate that is not in CCADB")
	}
}
