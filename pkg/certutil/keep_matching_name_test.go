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

package certutil

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"os"
	"testing"
)

func TestKeepMatchingDoesNotCountTrustedCertificatesAsSkipped(t *testing.T) {
	prev := pemParseWarn
	pemParseWarn = io.Discard
	t.Cleanup(func() { pemParseWarn = prev })

	data, err := os.ReadFile("../../testdata/lots.crt")
	if err != nil {
		t.Fatal(err)
	}
	first, rest := pem.Decode(data)
	second, _ := pem.Decode(rest)
	if first == nil || second == nil {
		t.Fatal("fixture needs two certificates")
	}
	normal := pem.EncodeToMemory(first)
	other := pem.EncodeToMemory(second)
	trusted := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: first.Bytes})
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})

	for _, includeBad := range []bool{false, true} {
		name := "trusted only raw entries"
		bundle := bytes.Join([][]byte{trusted, normal, trusted, other}, nil)
		wantSkipped := 0
		wantTrusted := 2
		if includeBad {
			name = "with unparsable certificate"
			bundle = append(bundle, bad...)
			wantSkipped = 1
		}
		t.Run(name, func(t *testing.T) {
			parsed, err := ParseAddPEMResult("bundle.pem", bundle)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Skipped != wantSkipped {
				t.Fatalf("parsed Skipped=%d, want %d", parsed.Skipped, wantSkipped)
			}
			current := parsed
			for pass := 1; pass <= 2; pass++ {
				var removed []*x509.Certificate
				current, removed = current.KeepMatching(func(c *x509.Certificate) bool {
					return bytes.Equal(c.Raw, first.Bytes)
				})
				if current.Skipped != wantSkipped {
					t.Errorf("pass %d: Skipped=%d, want %d", pass, current.Skipped, wantSkipped)
				}
				if pass == 1 && len(removed) != 1 {
					t.Errorf("removed=%d, want 1", len(removed))
				}
				if got := bytes.Count(encodeEntriesForTest(t, current.Entries), trusted); got != wantTrusted {
					t.Errorf("pass %d: preserved %d trusted blocks, want %d", pass, got, wantTrusted)
				}
			}
		})
	}

	// Filtering the standard parse output still counts an unparsable block.
	standard := ParsePEMResult(bytes.Join([][]byte{normal, bad}, nil))
	kept, _ := standard.KeepMatching(func(*x509.Certificate) bool { return true })
	if kept.Skipped != 1 || len(kept.Entries) != 2 {
		t.Errorf("standard bundle: Skipped=%d entries=%d, want 1 and 2", kept.Skipped, len(kept.Entries))
	}
}

func encodeEntriesForTest(t *testing.T, entries []PEMEntry) []byte {
	t.Helper()
	out, err := EncodePEMEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStringifyPKIXNameOrganizationAndUnit(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   pkix.Name
		want string
	}{
		{"unit only", pkix.Name{OrganizationalUnit: []string{"Research"}}, "Research"},
		{"empty organization value", pkix.Name{Organization: []string{""}, OrganizationalUnit: []string{"Research"}}, "Research"},
		{"organization only", pkix.Name{Organization: []string{"Example"}}, "Example"},
		{"both", pkix.Name{Organization: []string{"Example", "Corp"}, OrganizationalUnit: []string{"Research", "Other"}}, "Example Corp, Research"},
		{"common name", pkix.Name{OrganizationalUnit: []string{"Research"}, Names: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Common"}}}, "Common"},
		{"empty", pkix.Name{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := StringifyPKIXName(tc.in); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
