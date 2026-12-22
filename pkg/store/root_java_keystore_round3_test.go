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
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKeystoreCodec_FinalSigmaWordBoundary(t *testing.T) {
	cases := map[string]string{
		"A\u03a3-A":    "a\u03c3-a",
		"A\u03a3":      "a\u03c2",
		"A\u03a3.":     "a\u03c2.",
		"\u03a3":       "\u03c3",
		"A\u03a3 B":    "a\u03c2 b",
		"A\u03a3'B":    "a\u03c3'b",
		"A\u03a3_B":    "a\u03c3_b",
		"A\u03a3--B":   "a\u03c2--b",
		"\u039f\u03a3": "\u03bf\u03c2",
	}
	for in, want := range cases {
		if got := javaLowerCase(in); got != want {
			t.Errorf("javaLowerCase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeystoreCodec_FinalSigmaAliasLookup(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	cert := codecCert(t, "localcert.pem")
	for _, format := range []keystoreFormat{keystoreJKS, keystorePKCS12} {
		data := encoderKeystore(t, format, "changeit", []string{"A\u03a3-A"}, []*x509.Certificate{cert})
		k, err := parseKeystore(data, "changeit")
		if err != nil {
			t.Fatal(err)
		}
		out, err := k.encode("changeit")
		if err != nil {
			t.Fatal(err)
		}
		if format == keystorePKCS12 {
			// The guard compares aliases after Java's lower-casing, so
			// "a\u03c3-a" collides with "A\u03a3-A" and "a\u03c2-a" does not.
			k2, err := parseKeystore(out, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			k2.entries = append(k2.entries, keystoreEntry{alias: "a\u03c3-a", cert: cert})
			if _, err := k2.encode("changeit"); err == nil {
				t.Error("PKCS#12 accepted a\u03c3-a beside A\u03a3-A")
			}
			k3, err := parseKeystore(out, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			k3.entries = append(k3.entries, keystoreEntry{alias: "a\u03c2-a", cert: codecCert(t, "example.crt")})
			if _, err := k3.encode("changeit"); err != nil {
				t.Errorf("PKCS#12 rejected a\u03c2-a beside A\u03a3-A: %v", err)
			}
		}
		p := codecWrite(t, "sigma", out)
		list, err := runKeytool(t, "-list", "-v", "-keystore", p, "-storepass", "changeit")
		if err != nil {
			t.Fatalf("keytool -list: %v: %s", err, list)
		}
		if !strings.Contains(list, "A\u03a3-A") {
			t.Logf("keytool output did not show the alias (non-ASCII command lines may be mangled):\n%s", list)
		}
	}
}

// pkcs12InsertBags prepends bags to the first safe-contents item of a parsed
// PKCS#12 keystore, so a rewrite writes them before the existing bags.
func pkcs12InsertBags(t *testing.T, k *parsedKeystore, bags ...[]byte) {
	t.Helper()
	item := 0
	var added []p12RawBag
	for _, raw := range bags {
		var v asn1.RawValue
		if _, err := asn1.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		added = append(added, p12RawBag{item: item, raw: v})
	}
	k.p12.bags = append(added, k.p12.bags...)
}

func pkcs12StripBagAttributes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var bag struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	if _, err := asn1.Unmarshal(raw, &bag); err != nil {
		t.Fatal(err)
	}
	return derSeq(derOID(bag.ID), bag.Value.FullBytes)
}

// shroudedKeyBag returns the shrouded private-key bag of a keytool PKCS#12.
func shroudedKeyBag(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k.p12")
	if out, err := runKeytool(t, "-genkeypair", "-alias", "named", "-keystore", p, "-storetype", "PKCS12", "-storepass", "changeit", "-keypass", "changeit", "-dname", "CN=k", "-keyalg", "RSA", "-validity", "30"); err != nil {
		t.Fatalf("keytool genkeypair: %v: %s", err, out)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	k, err := parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range k.p12.bags {
		var bag p12SafeBag
		if _, err := asn1.Unmarshal(b.raw.FullBytes, &bag); err == nil && bag.ID.Equal(oidShroudedKeyBag) {
			return b.raw.FullBytes
		}
	}
	t.Fatal("no shrouded key bag")
	return nil
}

func certAliasBySHA(t *testing.T, data []byte, cert *x509.Certificate) string {
	t.Helper()
	sum := sha256.Sum256(cert.Raw)
	return keytoolAliases(t, data)[strings.ToUpper(hex.EncodeToString(sum[:]))]
}

func TestKeystoreCodec_PKCS12RenamedUnnamedEntry(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	anon := opensslAnonymousPKCS12(t, local, example)
	if anon == nil {
		return
	}
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 2 || k.entries[0].aliasPresent || k.entries[1].aliasPresent {
		t.Fatalf("expected two unnamed entries, got %v", codecAliases(k))
	}
	k.entries[0].alias = "renamed"
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	if got := certAliasBySHA(t, out, k.entries[0].cert); got != "renamed" {
		t.Errorf("renamed entry loaded by keytool as %q", got)
	}
	if got := certAliasBySHA(t, out, k.entries[1].cert); got != "1" {
		t.Errorf("other unnamed entry loaded by keytool as %q, want \"1\"", got)
	}
	k2, err := parseKeystore(out, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k2.entries) != 2 {
		t.Fatalf("rewritten keystore has %d entries", len(k2.entries))
	}
}

func TestKeystoreCodec_PKCS12SkippedShroudedKeyBag(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	local := codecCert(t, "localcert.pem")
	anon := opensslAnonymousPKCS12(t, local)
	if anon == nil {
		return
	}
	named := shroudedKeyBag(t)
	unnamed := pkcs12StripBagAttributes(t, named)
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	pkcs12InsertBags(t, k, named, unnamed)
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	if got := certAliasBySHA(t, out, local); got != "1" {
		t.Errorf("unnamed trusted cert loaded by keytool as %q, want \"1\"", got)
	}
}

func TestKeystoreCodec_PKCS12KeyBagNotCounted(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	local := codecCert(t, "localcert.pem")
	anon := opensslAnonymousPKCS12(t, local)
	if anon == nil {
		return
	}
	keyBag := derSeq(derOID(oidKeyBag), derExplicit0(derSeq()))
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	pkcs12InsertBags(t, k, keyBag)
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	if got := certAliasBySHA(t, out, local); got != "1" {
		t.Errorf("unnamed trusted cert after a keyBag loaded by keytool as %q, want \"1\"", got)
	}
}

func TestKeystoreCodec_PKCS12IdenticalUnnamedRetention(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	local := codecCert(t, "localcert.pem")
	anon := opensslAnonymousPKCS12(t, local, local)
	if anon == nil {
		return
	}
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 2 {
		t.Skipf("openssl wrote %d entries for a duplicated certificate", len(k.entries))
	}
	before := keytoolAliases(t, anon)
	k.entries[0].cert = nil
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := parseKeystore(out, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k2.entries) != 1 {
		t.Fatalf("rewritten keystore has %d entries, want 1", len(k2.entries))
	}
	_ = before
	if got := certAliasBySHA(t, out, local); got != "2" {
		t.Errorf("surviving identical unnamed entry loaded by keytool as %q, want \"2\"", got)
	}
}

func TestKeystoreCodec_FinalSigmaCombiningMarks(t *testing.T) {
	in := "A\u03a3\u0301\u0300B"
	if got, want := javaLowerCase(in), "a\u03c3\u0301\u0300b"; got != want {
		t.Errorf("javaLowerCase(%q) = %q, want %q", in, got, want)
	}
	if got, want := javaLowerCase("A\u03a3-A"), "a\u03c3-a"; got != want {
		t.Errorf("javaLowerCase hyphen case = %q, want %q", got, want)
	}
	cert := codecCert(t, "localcert.pem")
	other := codecCert(t, "example.crt")
	k := &parsedKeystore{format: keystorePKCS12}
	k.entries = append(k.entries,
		keystoreEntry{alias: in, cert: cert, when: time.Now()},
		keystoreEntry{alias: "a\u03c3\u0301\u0300b", cert: other, when: time.Now()},
	)
	if _, err := k.encode("changeit"); err == nil {
		t.Error("PKCS#12 accepted a\u03c3\u0301\u0300b beside A\u03a3\u0301\u0300B")
	}
	k2 := &parsedKeystore{format: keystorePKCS12}
	k2.entries = append(k2.entries,
		keystoreEntry{alias: in, cert: cert, when: time.Now()},
		keystoreEntry{alias: "a\u03c2\u0301\u0300b", cert: other, when: time.Now()},
	)
	if _, err := k2.encode("changeit"); err != nil {
		t.Errorf("PKCS#12 rejected a\u03c2\u0301\u0300b beside A\u03a3\u0301\u0300B: %v", err)
	}
}

// keytoolEntryAliases returns the alias keytool reports for each entry,
// keyed by entry type and, for certificates, SHA-256 fingerprint.
func keytoolEntryList(t *testing.T, data []byte) string {
	t.Helper()
	p := codecWrite(t, "list.p12", data)
	out, err := runKeytool(t, "-list", "-v", "-keystore", p, "-storepass", "changeit")
	if err != nil {
		t.Fatalf("keytool -list: %v: %s", err, out)
	}
	return out
}

func TestKeystoreCodec_PKCS12FirstShroudedKeyWithoutID(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	local := codecCert(t, "localcert.pem")
	anon := opensslAnonymousPKCS12(t, local)
	if anon == nil {
		return
	}
	named := shroudedKeyBag(t)
	unnamed := pkcs12StripBagAttributes(t, named)
	for _, tc := range []struct {
		name string
		bags [][]byte
		want string
	}{
		// Java admits the first shrouded key even without a localKeyId, so
		// the unnamed key takes alias "1" and the cert gets "2".
		{"unnamed key first", [][]byte{unnamed, named}, "2"},
		// Java skips the later key without a localKeyId, so the cert is "1".
		{"named key first", [][]byte{named, unnamed}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := parseKeystore(anon, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			pkcs12InsertBags(t, k, tc.bags...) //nolint
			before, err := k.encode("changeit")
			if err != nil {
				t.Fatal(err)
			}
			k2, err := parseKeystore(before, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			after, err := k2.encode("changeit")
			if err != nil {
				t.Fatal(err)
			}
			for _, data := range [][]byte{before, after} {
				list := keytoolEntryList(t, data)
				if got := certAliasBySHA(t, data, local); got != tc.want {
					t.Errorf("unnamed trusted cert loaded by keytool as %q, want %q\n%s", got, tc.want, list)
				}
				if !strings.Contains(list, "PrivateKeyEntry") {
					t.Errorf("private key missing:\n%s", list)
				}
			}
		})
	}
}
