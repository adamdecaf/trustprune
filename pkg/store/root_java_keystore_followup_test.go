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
	"strings"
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

func TestKeystoreCodec_FinalSigmaJavaWordRules(t *testing.T) {
	// Expected values are from OpenJDK 21 String.toLowerCase(Locale.ENGLISH),
	// which uses the same word rules as Locale.ROOT for these strings.
	cases := map[string]string{
		"A\u03a3\u0301.1B":       "a\u03c2\u0301.1b",
		"A\u03a3\u0301\u0302.1B": "a\u03c2\u0301\u0302.1b",
		"A\u03a3.1B":             "a\u03c2.1b",
		"A\u03a31.B":             "a\u03c21.b",
		"A\u03a3\u0301-1B":       "a\u03c2\u0301-1b",
		"A\u03a3\u0301:1B":       "a\u03c2\u0301:1b",
		"A\u03a3\u0301'1B":       "a\u03c2\u0301'1b",
		"A\u03a3\u0301.B":        "a\u03c3\u0301.b",
		"A\u03a3.B":              "a\u03c3.b",
		"A\u03a3-\u0301B":        "a\u03c2-\u0301b",
		"A\u03a3\u0301A":         "a\u03c3\u0301a",
		"A\u03a3\u0301-A":        "a\u03c3\u0301-a",
		"A\u03a3\u0301\u0300-B":  "a\u03c3\u0301\u0300-b",
		"A\u03a3\u0301\u0300.B":  "a\u03c3\u0301\u0300.b",
		"A\u03a3-A":              "a\u03c3-a",
		"A\u03a3\u0301\u0300B":   "a\u03c3\u0301\u0300b",
		"A\u03a3\u00ad\u00adB":   "a\u03c2\u00ad\u00adb",
		"A\u03a3\u00adB":         "a\u03c3\u00adb",
	}
	for in, want := range cases {
		if got := javaLowerCase(in); got != want {
			t.Errorf("javaLowerCase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeystoreCodec_FinalSigmaDigitPunctuationGuard(t *testing.T) {
	cert := codecCert(t, "localcert.pem")
	other := codecCert(t, "example.crt")
	build := func(alias string) *parsedKeystore {
		return &parsedKeystore{format: keystorePKCS12, entries: []keystoreEntry{
			{alias: "A\u03a3\u0301.1B", cert: cert, when: time.Now()},
			{alias: alias, cert: other, when: time.Now()},
		}}
	}
	if _, err := build("a\u03c2\u0301.1b").encode("changeit"); err == nil {
		t.Error("PKCS#12 accepted a\u03c2\u0301.1b beside A\u03a3\u0301.1B")
	}
	if _, err := build("a\u03c3\u0301.1b").encode("changeit"); err != nil {
		t.Errorf("PKCS#12 rejected a\u03c3\u0301.1b beside A\u03a3\u0301.1B: %v", err)
	}
}

func TestKeystoreCodec_LongSigmaAlias(t *testing.T) {
	const n = 10000
	in := strings.Repeat("\u03a3", n)
	want := strings.Repeat("\u03c3", n-1) + "\u03c2"
	start := time.Now()
	got := javaLowerCase(in)
	if got != want {
		t.Errorf("javaLowerCase of %d sigmas gave unexpected result", n)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("javaLowerCase of %d sigmas took %v", n, d)
	}
	// Sigmas separated by hyphens stay in one word, so only the last is final.
	in = strings.Repeat("\u03a3-", 2000) + "\u03a3"
	want = strings.Repeat("\u03c3-", 2000) + "\u03c2"
	if got := javaLowerCase(in); got != want {
		t.Error("javaLowerCase of hyphen-separated sigmas gave unexpected result")
	}
	for in, want := range map[string]string{
		"":              "",
		"Root-Alias":    "root-alias",
		"\u03c3\u03c2":  "\u03c3\u03c2",
		"\u0130stanbul": "i\u0307stanbul",
	} {
		if got := javaLowerCase(in); got != want {
			t.Errorf("javaLowerCase(%q) = %q, want %q", in, got, want)
		}
	}
}
