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

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// listCountrySamples maps sample root SHA-256 fingerprints to their names.
// The roots are the 10 CCADB samples from different countries used by the
// list -v CCADB column tests. QuoVadis (Subject C=BM, CCADB US), HARICA
// (C=GR, CCADB Global), and COMODO (C=GB, CCADB US,GB) differ between the
// two sources.
var listCountrySamples = map[string]string{
	"55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066": "Actalis Authentication Root CA",
	"2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41": "TunTrust Root CA",
	"657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305": "certSIGN ROOT CA G2",
	"513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6": "Security Communication RootCA2",
	"88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265": "NAVER Global Root Certification Authority",
	"5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6": "Hongkong Post Root CA 3",
	"e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703": "CA Disig Root R2",
	"8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdd240ea04daf58b47e1840": "QuoVadis Root CA 2 G3",
	"d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d": "HARICA TLS RSA Root CA 2021",
	"52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234": "COMODO RSA Certification Authority",
}

// writeListCountrySamples writes the sample roots to a PEM file and returns
// its path.
func writeListCountrySamples(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("pkg", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	found := 0
	for {
		var block *pem.Block
		block, body = pem.Decode(body)
		if block == nil {
			break
		}
		sum := sha256.Sum256(block.Bytes)
		if _, ok := listCountrySamples[hex.EncodeToString(sum[:])]; ok {
			out = append(out, pem.EncodeToMemory(block)...)
			found++
		}
	}
	if found != len(listCountrySamples) {
		t.Fatalf("found %d of %d sample roots", found, len(listCountrySamples))
	}
	path := filepath.Join(t.TempDir(), "samples.pem")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func sortedNames(names []string) string {
	sort.Strings(names)
	return strings.Join(names, "; ")
}

// jsonListNames returns the sample names in list --format json output.
func jsonListNames(t *testing.T, stdout string) string {
	t.Helper()
	var rows []struct {
		Subject string `json:"subject"`
	}
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("json: %v\n%s", err, stdout)
	}
	var names []string
	for _, r := range rows {
		for _, name := range listCountrySamples {
			if strings.Contains(r.Subject, "CN="+name) || strings.HasSuffix(r.Subject, name) {
				names = append(names, name)
			}
		}
	}
	return sortedNames(names)
}

// textListNames returns the sample names that appear in text list output.
func textListNames(stdout string) string {
	var names []string
	for fp, name := range listCountrySamples {
		// The default table shows a fingerprint preview and may cut SUBJECT,
		// so match the name or the 16-character preview.
		if strings.Contains(stdout, name) || strings.Contains(stdout, fp[:16]) {
			names = append(names, name)
		}
	}
	return sortedNames(names)
}

func TestListCountryFilter(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	file := writeListCountrySamples(t)

	for _, tc := range []struct {
		country string
		want    []string
	}{
		{"IT", []string{"Actalis Authentication Root CA"}},
		{"tn", []string{"TunTrust Root CA"}},
		{"JP", []string{"Security Communication RootCA2"}},
		{"bm", []string{"QuoVadis Root CA 2 G3"}},
		{"US", []string{"QuoVadis Root CA 2 G3", "COMODO RSA Certification Authority"}},
		{"GB", []string{"COMODO RSA Certification Authority"}},
		{"gr", []string{"HARICA TLS RSA Root CA 2021"}},
		{"DE", nil},
	} {
		want := sortedNames(tc.want)
		t.Run(tc.country, func(t *testing.T) {
			for _, format := range [][]string{{}, {"-v"}, {"--format", "json"}, {"--format", "tsv"}} {
				args := append([]string{"list", "--file", file, "--country", tc.country}, format...)
				res := runCLI(t, bin, home, args...)
				if res.code != 0 {
					t.Fatalf("%v: code=%d stderr=%s", args, res.code, res.stderr)
				}
				var got string
				if len(format) == 2 && format[1] == "json" {
					got = jsonListNames(t, res.stdout)
					if len(tc.want) == 0 && strings.TrimSpace(res.stdout) != "[]" {
						t.Errorf("%v: stdout=%q, want []", args, res.stdout)
					}
				} else {
					got = textListNames(res.stdout)
				}
				if got != want {
					t.Errorf("%v: got %q, want %q\n%s", args, got, want, res.stdout)
				}
			}
			res := runCLI(t, bin, home, "list", "--file", file, "--country", tc.country, "--count")
			if res.code != 0 || strings.TrimSpace(res.stdout) != strconv.Itoa(len(tc.want)) {
				t.Errorf("--count %s: code=%d stdout=%q, want %d", tc.country, res.code, res.stdout, len(tc.want))
			}
		})
	}
}

func TestListCountryInvalid(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	file := writeListCountrySamples(t)
	for _, bad := range []string{"", "U", "USA", "U1", "12"} {
		res := runCLI(t, bin, home, "list", "--file", file, "--country", bad)
		if res.code != 2 {
			t.Errorf("--country %q: code=%d, want 2\nstderr=%s", bad, res.code, res.stderr)
		}
		if !strings.Contains(res.stderr, "--country") {
			t.Errorf("--country %q: stderr %q does not name --country", bad, res.stderr)
		}
	}
	res := runCLI(t, bin, home, "list", "--help")
	if !strings.Contains(res.stdout, "--country XX") {
		t.Errorf("list --help does not describe --country:\n%s", res.stdout)
	}
}

func TestListCountryAcrobatAndWhitespace(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	file := writeListCountrySamples(t)

	res := runCLI(t, bin, home, "list", "--app", "acrobat", "--country", "US")
	if res.code != 2 || !strings.Contains(res.stderr, "--app acrobat") || !strings.Contains(res.stderr, "--country") {
		t.Errorf("list --app acrobat --country US: code=%d stderr=%q, want exit 2 naming acrobat and --country", res.code, res.stderr)
	}

	for _, bad := range []string{" US ", " US", "US ", "\tUS"} {
		res := runCLI(t, bin, home, "list", "--file", file, "--country", bad)
		if res.code != 2 || !strings.Contains(res.stderr, "--country") {
			t.Errorf("--country %q: code=%d stderr=%q, want exit 2", bad, res.code, res.stderr)
		}
	}
}

func TestListCountryOut(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	file := writeListCountrySamples(t)

	for _, format := range []string{"table", "json"} {
		outPath := filepath.Join(t.TempDir(), "out.txt")
		res := runCLI(t, bin, home, "list", "--file", file, "--country", "US", "--format", format, "--out", outPath)
		if res.code != 0 {
			t.Fatalf("%s: code=%d stderr=%s", format, res.code, res.stdout+res.stderr)
		}
		if res.stdout != "" {
			t.Errorf("%s: stdout = %q, want empty with --out", format, res.stdout)
		}
		// #nosec G304 -- output path under t.TempDir
		body, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if format == "json" {
			got = jsonListNames(t, string(body))
		} else {
			got = textListNames(string(body))
		}
		want := sortedNames([]string{"QuoVadis Root CA 2 G3", "COMODO RSA Certification Authority"})
		if got != want {
			t.Errorf("%s --out: got %q, want %q\n%s", format, got, want, body)
		}
	}
}
