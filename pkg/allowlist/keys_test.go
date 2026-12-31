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
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestFromBytesAllowlistKeys(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	cases := []struct {
		name string
		body string
		want Allowlist
		err  string
	}{
		{name: "yaml", body: "fingerprints: [" + a + "]\ncountries: [US]\ncountry-source: ccadb\n", want: Allowlist{Fingerprints: []string{a}, Countries: []string{"US"}, CountrySource: "ccadb"}},
		{name: "json", body: fmt.Sprintf("{\"fingerprints\":[%q],\"Countries\":[\"US\"],\"country-source\":\"subject\"}", a), want: Allowlist{Fingerprints: []string{a}, Countries: []string{"US"}, CountrySource: "subject"}},
		{name: "json compatible case", body: "{\"countries\":[\"US\"],\"Country-Source\":\"ccadb\"}", want: Allowlist{Countries: []string{"US"}, CountrySource: "ccadb"}},
		{name: "legacy yaml", body: "Fingerprints:\n  - " + a + "\ncountries: [US]\n", want: Allowlist{Fingerprints: []string{a}, Countries: []string{"US"}}},
		{name: "legacy quoted yaml", body: "\"Fingerprints\": [" + a + "]\n", want: Allowlist{Fingerprints: []string{a}}},
		{name: "legacy json", body: fmt.Sprintf("{\"Fingerprints\":[%q]}", a), want: Allowlist{Fingerprints: []string{a}}},
		{name: "json precedence", body: fmt.Sprintf("{\"fingerprints\":[%q],\"Fingerprints\":[%q]}", a, b), want: Allowlist{Fingerprints: []string{a}}},
		{name: "yaml conflict", body: "Fingerprints: [" + a + "]\nfingerprints: [" + b + "]\n", err: "both fingerprints and legacy Fingerprints"},
		{name: "legacy yaml malformed", body: "Fingerprints: [abc]\n", err: "fingerprints[0]"},
		{name: "legacy yaml wrong type", body: "Fingerprints: abc\n", err: "cannot unmarshal"},
		{name: "unknown yaml", body: "fingerprints: [" + a + "]\nfingerprint: [" + b + "]\n", err: "unknown key \"fingerprint\" (keys: fingerprints, countries, country-source; legacy key: Fingerprints)"},
		{name: "unknown json", body: fmt.Sprintf("{\"fingerprints\":[%q],\"fingerprint\":[%q]}", a, b), err: "unknown key \"fingerprint\""},
		{name: "unknown json with wrong type", body: "{\"fingerprints\":\"bad\",\"extra\":true}", err: "unknown key \"extra\""},
		{name: "ineffective json case", body: fmt.Sprintf("{\"FINGERPRINTS\":[%q]}", a), err: "unknown key \"FINGERPRINTS\""},
		{name: "ineffective yaml countries", body: "Countries: [US]\n", err: "unknown key \"Countries\""},
		{name: "quoted merge yaml", body: "\"<<\": {}\n", err: "unknown key \"<<\""},
		{name: "non-scalar yaml", body: "? [a, b]\n: value\n", err: "unknown key"},
		{name: "merged yaml", body: "<<: {Fingerprints: [" + a + "]}\ncountries: [US]\n", want: Allowlist{Fingerprints: []string{a}, Countries: []string{"US"}}},
		{name: "merged yaml unknown", body: "<<: [{fingerprints: [" + a + "]}, {extra: []}]\n", err: "unknown key \"extra\""},
		{name: "empty", body: ""},
		{name: "null", body: "null\n"},
		{name: "empty object", body: "{}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromBytes([]byte(tc.body))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("got %+v, err=%v; want error containing %q", got, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "allow.yaml")
	if err := os.WriteFile(path, []byte("fingerprint: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func() (Allowlist, error){
		"FromFile":      func() (Allowlist, error) { return FromFile(path) },
		"FromPathOrURL": func() (Allowlist, error) { return FromPathOrURL(path, FetchOptions{}) },
	} {
		if _, err := load(); err == nil || !strings.HasPrefix(err.Error(), path+": unknown key ") {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}
