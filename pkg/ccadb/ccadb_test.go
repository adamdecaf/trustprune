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

package ccadb

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// maxTableAge is how old the embedded CCADB table may be before
// TestGeneratedTableNotStale fails.
const maxTableAge = 365 * 24 * time.Hour

const regenerateHint = "refresh the CCADB snapshot and table with: make update-ccadb"

func TestNormalizeSHA256(t *testing.T) {
	const want = "55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066"
	colon := strings.ToUpper(want[:2])
	for i := 2; i < len(want); i += 2 {
		colon += ":" + strings.ToUpper(want[i:i+2])
	}
	for _, in := range []string{
		want,
		strings.ToUpper(want),
		colon,
		"sha256:" + strings.ToUpper(want),
		"  " + want + "\n",
		strings.ReplaceAll(want, "", " ")[1:],
	} {
		if got := NormalizeSHA256(in); got != want {
			t.Errorf("NormalizeSHA256(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "abc", want[:63], want + "0", strings.Replace(want, "5", "g", 1)} {
		if got := NormalizeSHA256(in); got != "" {
			t.Errorf("NormalizeSHA256(%q) = %q, want empty", in, got)
		}
	}
}

func TestLookup(t *testing.T) {
	const fp = "55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066"
	got, ok := Lookup(fp)
	if !ok {
		t.Fatalf("Lookup(%s) not found", fp)
	}
	if got.Owner != "Actalis" || got.GeographicFocus != "Italy" || got.Country() != "IT" {
		t.Errorf("Lookup(%s) = %+v", fp, got)
	}
	upper, ok := Lookup(strings.ToUpper(fp))
	if !ok || !reflect.DeepEqual(upper, got) {
		t.Errorf("uppercase lookup = %+v, %v", upper, ok)
	}
	for _, in := range []string{"", "not-hex", strings.Repeat("0", 64)} {
		if _, ok := Lookup(in); ok {
			t.Errorf("Lookup(%q) found, want not found", in)
		}
	}
}

func TestLookupCert(t *testing.T) {
	certs := loadChromeRoots(t)
	found := 0
	for _, c := range certs {
		info, ok := LookupCert(c)
		if !ok {
			continue
		}
		found++
		sum := sha256.Sum256(c.Raw)
		if info.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("LookupCert(%s) SHA256 = %s", c.Subject.CommonName, info.SHA256)
		}
	}
	if found == 0 {
		t.Fatal("no Chrome Root Store certificate found in the CCADB table")
	}
	if _, ok := LookupCert(nil); ok {
		t.Error("LookupCert(nil) found, want not found")
	}
	if _, ok := LookupCert(&x509.Certificate{}); ok {
		t.Error("LookupCert(empty) found, want not found")
	}
}

func loadChromeRoots(t *testing.T) []*x509.Certificate {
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

// TestSampleRoots checks 10 real roots from different countries. It compares
// the certificate Subject C with the CCADB owner and Geographic Focus, and
// includes roots whose Subject C differs from the CCADB country.
func TestSampleRoots(t *testing.T) {
	byFP := map[string]*x509.Certificate{}
	for _, c := range loadChromeRoots(t) {
		sum := sha256.Sum256(c.Raw)
		byFP[hex.EncodeToString(sum[:])] = c
	}

	cases := []struct {
		name      string
		fp        string
		subjectC  string
		owner     string
		focus     string
		countries []string
	}{
		{"Actalis Authentication Root CA", "55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066", "IT", "Actalis", "Italy", []string{"IT"}},
		{"TunTrust Root CA", "2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41", "TN", "Agence Nationale de Certification Electronique", "Tunisia", []string{"TN"}},
		{"certSIGN ROOT CA G2", "657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305", "RO", "certSIGN", "Romania", []string{"RO"}},
		{"Security Communication RootCA2", "513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6", "JP", "SECOM Trust Systems Co., Ltd.", "Japan", []string{"JP"}},
		{"NAVER Global Root Certification Authority", "88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265", "KR", "NAVER Cloud Trust Services", "South Korea", []string{"KR"}},
		{"Hongkong Post Root CA 3", "5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6", "HK", "Government of Hong Kong (SAR), Hongkong Post, Certizen", "Hong Kong (SAR), China", []string{"HK"}},
		{"CA Disig Root R2", "e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703", "SK", "Disig, a.s.", "Slovak Republic", []string{"SK"}},
		// Subject C differs from the CCADB owner focus.
		{"QuoVadis Root CA 2 G3", "8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdD240ea04daf58b47e1840", "BM", "DigiCert", "USA, Global", []string{"US"}},
		{"HARICA TLS RSA Root CA 2021", "d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d", "GR", "HARICA", "Global", nil},
		{"COMODO RSA Certification Authority", "52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234", "GB", "Sectigo", "USA, UK, Global", []string{"US", "GB"}},
	}
	countries := map[string]bool{}
	differing := 0
	for _, tc := range cases {
		fp := strings.ToLower(tc.fp)
		info, ok := Lookup(fp)
		if !ok {
			t.Errorf("%s: %s not in CCADB table", tc.name, fp)
			continue
		}
		if info.Owner != tc.owner || info.GeographicFocus != tc.focus || !slices.Equal(info.Countries, tc.countries) {
			t.Errorf("%s: owner=%q focus=%q countries=%v, want %q %q %v", tc.name, info.Owner, info.GeographicFocus, info.Countries, tc.owner, tc.focus, tc.countries)
		}
		cert, ok := byFP[fp]
		if !ok {
			t.Errorf("%s: certificate not in pkg/store/chrome_root_store.pem", tc.name)
			continue
		}
		subjectC := ""
		if len(cert.Subject.Country) > 0 {
			subjectC = cert.Subject.Country[0]
		}
		if subjectC != tc.subjectC {
			t.Errorf("%s: Subject C = %q, want %q", tc.name, subjectC, tc.subjectC)
		}
		if certInfo, ok := LookupCert(cert); !ok || certInfo.SHA256 != fp {
			t.Errorf("%s: LookupCert did not return %s", tc.name, fp)
		}
		if subjectC != "" {
			countries[subjectC] = true
		}
		if !slices.Contains(info.Countries, subjectC) || info.Country() != subjectC {
			differing++
		}
	}
	if len(cases) < 10 {
		t.Fatalf("only %d sample roots", len(cases))
	}
	if len(countries) < 10 {
		t.Errorf("sample roots cover %d Subject countries, want at least 10", len(countries))
	}
	if differing < 3 {
		t.Errorf("only %d samples where Subject C differs from the CCADB country", differing)
	}
}

func TestCountriesInFocus(t *testing.T) {
	cases := []struct {
		focus string
		want  []string
	}{
		{"", nil},
		{"Global", nil},
		{"Italy", []string{"IT"}},
		{"USA, Global", []string{"US"}},
		{"USA, UK, Global", []string{"US", "GB"}},
		{"Germany, Europe, Global", []string{"DE"}},
		{"Finland, Sweden, Norway, Denmark, Lithuania, Estonia", []string{"FI", "SE", "NO", "DK", "LT", "EE"}},
		{"Hong Kong (SAR), China", []string{"HK"}},
		{"Basque Country, Spain", []string{"ES"}},
		{"Valencia region of Spain", []string{"ES"}},
		{"Mainly Spain, European Union", []string{"ES"}},
		{"Portugal mostly and European Union", []string{"PT"}},
		{"Slovak Republic", []string{"SK"}},
		{"South Korea", []string{"KR"}},
		{"South Africa", []string{"ZA"}},
		{"Switzerland - Certificate services are offered worldwide, but due to the SwissSign’s geographical location the focus is on Europe, specifically Switzerland and German, French and Italian-speaking countries.", []string{"CH"}},
		{"spain, SPAIN", []string{"ES"}},
	}
	for _, tc := range cases {
		if got := CountriesInFocus(tc.focus); !slices.Equal(got, tc.want) {
			t.Errorf("CountriesInFocus(%q) = %v, want %v", tc.focus, got, tc.want)
		}
		if u := UnknownFocusText(tc.focus); u != "" {
			t.Errorf("UnknownFocusText(%q) = %q, want empty", tc.focus, u)
		}
	}
	for _, focus := range []string{"Atlantis", "Ukraine", "Spain, Freedonia"} {
		if UnknownFocusText(focus) == "" {
			t.Errorf("UnknownFocusText(%q) empty, want unrecognized text", focus)
		}
	}
	info := RootInfo{Countries: []string{"US", "GB"}}
	if info.Country() != "" {
		t.Errorf("Country() for two countries = %q, want empty", info.Country())
	}
}

const fixtureHeader = "Owner,Common Name or Certificate Name,SHA-256 Fingerprint,Geographic Focus\n"

func TestParseIncludedRoots(t *testing.T) {
	csv := "\ufeff" + fixtureHeader +
		"Zeta CA,Zeta Root,AA" + strings.Repeat("00", 31) + ",\"USA, Global\"\n" +
		"Alpha CA,Alpha Root," + strings.ToUpper("11"+strings.Repeat("22", 31)) + ",Italy\n" +
		"Beta CA,Beta Root," + strings.Repeat("33", 32) + ",Global\n"
	got, err := ParseIncludedRoots(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	want := []Record{
		{SHA256: "11" + strings.Repeat("22", 31), Owner: "Alpha CA", Name: "Alpha Root", GeographicFocus: "Italy"},
		{SHA256: strings.Repeat("33", 32), Owner: "Beta CA", Name: "Beta Root", GeographicFocus: "Global"},
		{SHA256: "aa" + strings.Repeat("00", 31), Owner: "Zeta CA", Name: "Zeta Root", GeographicFocus: "USA, Global"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseIncludedRoots = %+v\nwant %+v", got, want)
	}
}

func TestParseIncludedRootsErrors(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	cases := map[string]string{
		"empty":            "",
		"missing column":   "Owner,SHA-256 Fingerprint\nA," + fp + "\n",
		"bad fingerprint":  fixtureHeader + "A,A Root,xyz,Italy\n",
		"empty owner":      fixtureHeader + ",A Root," + fp + ",Italy\n",
		"unknown focus":    fixtureHeader + "A,A Root," + fp + ",Atlantis\n",
		"conflicting rows": fixtureHeader + "A,A Root," + fp + ",Italy\nB,A Root," + fp + ",Italy\n",
		"no rows":          fixtureHeader,
	}
	for name, csv := range cases {
		if _, err := ParseIncludedRoots(strings.NewReader(csv)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Identical duplicate rows are accepted once.
	dup := fixtureHeader + "A,A Root," + fp + ",Italy\nA,A Root," + fp + ",Italy\n"
	got, err := ParseIncludedRoots(strings.NewReader(dup))
	if err != nil || len(got) != 1 {
		t.Errorf("duplicate rows: %v, %v", got, err)
	}
}

// TestGeneratedTableIntegrity checks the embedded table is non-empty, keyed
// by normalized SHA-256 fingerprints, has owners, and matches the checked-in
// CSV snapshot exactly.
func TestGeneratedTableIntegrity(t *testing.T) {
	if Len() == 0 {
		t.Fatal("embedded CCADB table is empty")
	}
	hexFP := regexp.MustCompile("^[0-9a-f]{64}$")
	roots := Roots()
	for i, r := range roots {
		if !hexFP.MatchString(r.SHA256) {
			t.Errorf("key %q is not 64 lowercase hex characters", r.SHA256)
		}
		if strings.TrimSpace(r.Owner) == "" {
			t.Errorf("%s: empty owner", r.SHA256)
		}
		if i > 0 && roots[i-1].SHA256 >= r.SHA256 {
			t.Errorf("Roots() not sorted at %s", r.SHA256)
		}
		if u := UnknownFocusText(r.GeographicFocus); u != "" {
			t.Errorf("%s: Geographic Focus %q has unrecognized text %q", r.SHA256, r.GeographicFocus, u)
		}
	}

	body, err := os.ReadFile(filepath.Join("testdata", "ccadb-included-ca-certificates.csv"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")))
	if got := hex.EncodeToString(sum[:]); got != generatedSnapshotSHA256 {
		t.Errorf("snapshot SHA-256 %s differs from generated table %s; regenerate with make ccadb-roots", got, generatedSnapshotSHA256)
	}
	records, err := ParseIncludedRoots(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(roots) {
		t.Fatalf("snapshot has %d roots, table has %d; regenerate with make ccadb-roots", len(records), len(roots))
	}
	for i, rec := range records {
		r := roots[i]
		if rec.SHA256 != r.SHA256 || rec.Owner != r.Owner || rec.Name != r.Name || rec.GeographicFocus != r.GeographicFocus {
			t.Errorf("snapshot row %+v differs from table %+v; regenerate with make ccadb-roots", rec, r)
		}
	}
	if SourceURL() != ReportURL {
		t.Errorf("SourceURL() = %q, want %q", SourceURL(), ReportURL)
	}

	src, err := os.ReadFile("zz_generated_roots.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(src, []byte("Generated on ")) {
		t.Error("zz_generated_roots.go is missing the Generated on line")
	}
	if regexp.MustCompile("Generated on [^\n]* by ").Match(src) {
		t.Error("generated file must not include a username on the Generated on line")
	}
}

// TestGeneratedTableNotStale fails when the CCADB snapshot behind the
// embedded table was downloaded more than maxTableAge ago, so the owner and
// country data gets refreshed. It checks the snapshot retrieval time, not
// the generation time, because regenerating offline from an old snapshot
// updates generatedAt but not snapshotFetchedAt.
func TestGeneratedTableNotStale(t *testing.T) {
	at := SnapshotFetchedAt()
	if at.IsZero() {
		t.Fatalf("snapshotFetchedAt %q is not RFC 3339; %s", snapshotFetchedAt, regenerateHint)
	}
	age := time.Since(at)
	if age > maxTableAge {
		t.Fatalf("CCADB included-roots snapshot was downloaded on %s, %d days ago (limit %d days); %s",
			at.Format(time.RFC3339), int(age.Hours()/24), int(maxTableAge.Hours()/24), regenerateHint)
	}
	if age < -48*time.Hour {
		t.Fatalf("CCADB included-roots snapshot download time %s is in the future", at.Format(time.RFC3339))
	}
}

func TestCountriesInFocusWordBoundary(t *testing.T) {
	for _, focus := range []string{"NotItaly", "xSpain", "Italyish", "preUSA", "Not_Italy", "Italy_"} {
		if got := CountriesInFocus(focus); len(got) != 0 {
			t.Errorf("CountriesInFocus(%q) = %v, want none", focus, got)
		}
		if UnknownFocusText(focus) == "" {
			t.Errorf("UnknownFocusText(%q) is empty, want the unrecognized text", focus)
		}
	}
	// Phrases at the start, after separators, and at the end still match.
	for focus, want := range map[string][]string{
		"Italy":          {"IT"},
		"(Italy)":        {"IT"},
		"Global, Italy.": {"IT"},
		"Italy/Spain":    {"IT", "ES"},
		"Global - Spain": {"ES"},
	} {
		if got := CountriesInFocus(focus); !slices.Equal(got, want) {
			t.Errorf("CountriesInFocus(%q) = %v, want %v", focus, got, want)
		}
	}
}

// TestOfflineRegenerationKeepsSnapshotTime checks that regenerating the table
// from the checked-in snapshot does not move snapshotFetchedAt forward, so the
// freshness test still sees the age of the downloaded report.
// genResult runs the generator offline (-file snapshot, no -fetch) with -out
// set to out and -date set to date, and returns its combined output.
func genResult(t *testing.T, goTool, out, date string) ([]byte, error) {
	t.Helper()
	snapshot := filepath.Join("testdata", "ccadb-included-ca-certificates.csv")
	cmd := exec.Command(goTool, "run", filepath.Join("gen", "roots_gen.go"), "-file", snapshot, "-out", out, "-date", date) //nolint:gosec // G204: fixed generator command with test-controlled paths
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	return cmd.CombinedOutput()
}

func readGenerated(t *testing.T, path string) string {
	t.Helper()
	src, err := os.ReadFile(path) //nolint:gosec // G304: path is inside t.TempDir() or the package directory
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// TestOfflineRegenerationKeepsSnapshotTime checks that regenerating the table
// from the checked-in snapshot does not move snapshotFetchedAt forward, so the
// freshness test still sees the age of the downloaded report.
func TestOfflineRegenerationKeepsSnapshotTime(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "zz_generated_roots.go")
	// Start from an output that already records a snapshot retrieval time.
	if err := os.WriteFile(out, []byte(readGenerated(t, "zz_generated_roots.go")), 0o644); err != nil {
		t.Fatal(err)
	}
	want := `snapshotFetchedAt = "` + SnapshotFetchedAt().Format(time.RFC3339) + `"`
	if !strings.Contains(readGenerated(t, out), want) {
		t.Fatalf("starting output is missing %s", want)
	}
	for _, date := range []string{"2020-01-01T00:00:00Z", "2026-12-22T00:00:00Z"} {
		if b, err := genResult(t, goTool, out, date); err != nil {
			t.Fatalf("generator: %v\n%s", err, b)
		}
		src := readGenerated(t, out)
		if !strings.Contains(src, `generatedAt = "`+date+`"`) {
			t.Errorf("offline regeneration did not set generatedAt to %s", date)
		}
		if !strings.Contains(src, want) {
			t.Errorf("offline regeneration changed snapshotFetchedAt:\n%s", src)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("generator left temporary files: %v", entries)
	}
}

// TestOfflineRegenerationNeedsSnapshotTime checks that offline generation
// fails, instead of stamping the generation time, when the previous
// snapshotFetchedAt cannot be read.
func TestOfflineRegenerationNeedsSnapshotTime(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	cases := map[string]struct {
		seed   string
		exists bool
	}{
		"missing output file": {},
		"missing constant":    {seed: "package ccadb\n", exists: true},
		"empty constant":      {seed: "package ccadb\n\nconst snapshotFetchedAt = \"\"\n", exists: true},
		"invalid constant":    {seed: "package ccadb\n\nconst snapshotFetchedAt = \"yesterday\"\n", exists: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "zz_generated_roots.go")
			if tc.exists {
				if err := os.WriteFile(out, []byte(tc.seed), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			b, err := genResult(t, goTool, out, "2026-12-22T00:00:00Z")
			if err == nil {
				t.Fatalf("offline generation succeeded without a previous snapshotFetchedAt:\n%s", b)
			}
			if !strings.Contains(string(b), "offline generation needs the snapshot retrieval time") {
				t.Errorf("unexpected error output:\n%s", b)
			}
			if tc.exists {
				if got := readGenerated(t, out); got != tc.seed {
					t.Errorf("failed generation changed the output:\n%s", got)
				}
			} else if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Errorf("failed generation created %s", out)
			}
		})
	}
}

// TestFetchWithPastDateRecordsFetchTime runs the generator with -fetch against
// a local server and a past -date. generatedAt must be the supplied date, and
// snapshotFetchedAt must be the time of the download, not the past date.
func TestFetchWithPastDateRecordsFetchTime(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	report, err := os.ReadFile(filepath.Join("testdata", "ccadb-included-ca-certificates.csv"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(report)
	}))
	defer srv.Close()

	dir := t.TempDir()
	out := filepath.Join(dir, "zz_generated_roots.go")
	snapOut := filepath.Join(dir, "snapshot.csv")
	const past = "2020-01-01T00:00:00Z"
	before := time.Now().UTC().Add(-time.Second)
	cmd := exec.Command(goTool, "run", filepath.Join("gen", "roots_gen.go"), "-fetch", "-url", srv.URL, "-snapshot-out", snapOut, "-out", out, "-date", past) //nolint:gosec // G204: fixed generator command with test-controlled paths
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generator: %v\n%s", err, b)
	}
	after := time.Now().UTC().Add(time.Second)

	src := readGenerated(t, out)
	if !strings.Contains(src, `generatedAt = "`+past+`"`) {
		t.Errorf("generatedAt is not the supplied -date:\n%s", src)
	}
	m := regexp.MustCompile(`snapshotFetchedAt = "([^"]*)"`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("no snapshotFetchedAt in output:\n%s", src)
	}
	fetched, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		t.Fatal(err)
	}
	if fetched.Before(before) || fetched.After(after) {
		t.Errorf("snapshotFetchedAt = %s, want the fetch time between %s and %s", fetched.Format(time.RFC3339), before.Format(time.RFC3339), after.Format(time.RFC3339))
	}
	if got, err := os.ReadFile(snapOut); err != nil || !bytes.Equal(got, report) { //nolint:gosec // G304: path is inside t.TempDir()
		t.Errorf("snapshot-out not written with the downloaded report: %v", err)
	}
}
