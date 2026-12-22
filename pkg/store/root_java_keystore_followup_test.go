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

package store

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"
)

func TestKeystoreCodec_FinalSigmaCombiningMarkPunctuation(t *testing.T) {
	cases := map[string]string{
		"A\u03a3\u0301\u0300-B": "a\u03c3\u0301\u0300-b",
		"A\u03a3\u0301-B":       "a\u03c3\u0301-b",
		"A\u03a3\u0301\u0300.B": "a\u03c3\u0301\u0300.b",
		"A\u03a3\u0301":         "a\u03c2\u0301",
		"A\u03a3\u0301\u0300 B": "a\u03c2\u0301\u0300 b",
		"A\u03a3-\u0301B":       "a\u03c2-\u0301b",
		"A\u03a3\u0301--B":      "a\u03c2\u0301--b",
		"A\u03a3\u0301\u0300B":  "a\u03c3\u0301\u0300b",
		"A\u03a3-A":             "a\u03c3-a",
	}
	for in, want := range cases {
		if got := javaLowerCase(in); got != want {
			t.Errorf("javaLowerCase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeystoreCodec_FinalSigmaCombiningMarkGuard(t *testing.T) {
	cert := codecCert(t, "localcert.pem")
	other := codecCert(t, "example.crt")
	for _, tc := range []struct {
		alias    string
		collides string
		distinct string
	}{
		{"A\u03a3\u0301\u0300-B", "a\u03c3\u0301\u0300-b", "a\u03c2\u0301\u0300-b"},
		{"A\u03a3\u0301-B", "a\u03c3\u0301-b", "a\u03c2\u0301-b"},
		{"A\u03a3\u0301\u0300.B", "a\u03c3\u0301\u0300.b", "a\u03c2\u0301\u0300.b"},
	} {
		build := func(alias string) *parsedKeystore {
			return &parsedKeystore{format: keystorePKCS12, entries: []keystoreEntry{
				{alias: tc.alias, cert: cert, when: time.Now()},
				{alias: alias, cert: other, when: time.Now()},
			}}
		}
		if _, err := build(tc.collides).encode("changeit"); err == nil {
			t.Errorf("PKCS#12 accepted %q beside %q", tc.collides, tc.alias)
		}
		if _, err := build(tc.distinct).encode("changeit"); err != nil {
			t.Errorf("PKCS#12 rejected %q beside %q: %v", tc.distinct, tc.alias, err)
		}
	}
}

func TestKeystoreCodec_RejectReplacedCertificate(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	for _, format := range []keystoreFormat{keystoreJKS, keystorePKCS12} {
		data := encoderKeystore(t, format, "changeit", []string{"local"}, []*x509.Certificate{local})
		k, err := parseKeystore(data, "changeit")
		if err != nil {
			t.Fatal(err)
		}
		if len(k.entries) != 1 {
			t.Fatalf("entries %d", len(k.entries))
		}
		// Rewriting the same certificate, even as another parsed copy, is fine.
		same, err := x509.ParseCertificate(local.Raw)
		if err != nil {
			t.Fatal(err)
		}
		k.entries[0].cert = same
		if _, err := k.encode("changeit"); err != nil {
			t.Errorf("format %d: unchanged certificate rejected: %v", format, err)
		}
		k.entries[0].cert = example
		if _, err := k.encode("changeit"); err == nil {
			t.Errorf("format %d: in-place certificate replacement was accepted", format)
		}
		// Clearing the entry and adding a new one replaces the certificate.
		k.entries[0].cert = nil
		k.entries = append(k.entries, keystoreEntry{alias: "local", cert: example, when: time.Now()})
		out, err := k.encode("changeit")
		if err != nil {
			t.Fatalf("format %d: clear and add: %v", format, err)
		}
		k2, err := parseKeystore(out, "changeit")
		if err != nil {
			t.Fatal(err)
		}
		if len(k2.entries) != 1 || !bytes.Equal(k2.entries[0].cert.Raw, example.Raw) {
			t.Errorf("format %d: replacement certificate not written", format)
		}
	}
}
