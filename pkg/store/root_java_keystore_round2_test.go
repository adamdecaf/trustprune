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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestKeystoreCodec_JavaLowerCase(t *testing.T) {
	cases := map[string]string{
		"ASCII-Alias":        "ascii-alias",
		"\u0130stanbul":      "i\u0307stanbul",
		"\u0130":             "i\u0307",
		"I":                  "i",
		"\u0391\u03A3":       "\u03B1\u03C2",
		"\u03A3\u0391":       "\u03C3\u03B1",
		"\u0391\u03A3\u0391": "\u03B1\u03C3\u03B1",
		"\u0391\u03A3.":      "\u03B1\u03C2.",
		"\u00C4\u00D6\u00DC": "\u00E4\u00F6\u00FC",
	}
	for in, want := range cases {
		if got := javaLowerCase(in); got != want {
			t.Errorf("javaLowerCase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeystoreCodec_JavaLowerCaseAlias(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	dotted := "i\u0307stanbul"
	// The JKS writer stores the alias as Java would lowercase it.
	data := encoderKeystore(t, keystoreJKS, "changeit", []string{"\u0130stanbul"}, []*x509.Certificate{local})
	k, err := parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 1 || k.entries[0].alias != dotted {
		t.Fatalf("stored alias %q, want %q", k.entries[0].alias, dotted)
	}
	if _, err := exec.LookPath("keytool"); err == nil {
		p := codecWrite(t, "dotted.jks", data)
		if runtime.GOOS == "windows" {
			// Windows passes command-line arguments to keytool through a
			// code page that cannot carry this alias. Check that keytool
			// reads the keystore without putting the alias on the command
			// line; the stored alias is checked in process above.
			if out, err := runKeytool(t, "-list", "-keystore", p, "-storepass", "changeit"); err != nil {
				t.Errorf("keytool cannot read the stored keystore: %v: %s", err, out)
			}
		} else if out, err := runKeytool(t, "-list", "-keystore", p, "-storepass", "changeit", "-alias", dotted); err != nil {
			t.Errorf("keytool cannot find the stored alias: %v: %s", err, out)
		}
	}
	// Both guards treat U+0130 and "i" + U+0307 as one alias, as Java does.
	for _, f := range []keystoreFormat{keystoreJKS, keystorePKCS12} {
		k := &parsedKeystore{format: f, version: 2}
		k.entries = append(k.entries,
			keystoreEntry{alias: "\u0130stanbul", cert: local, when: time.Now()},
			keystoreEntry{alias: dotted, cert: example, when: time.Now()})
		if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
			t.Errorf("format %d: U+0130 and i+U+0307 aliases accepted together: %v", f, err)
		}
	}
}

func TestKeystoreCodec_EmptyAliases(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	// JKS: two new entries with the empty alias.
	k := &parsedKeystore{format: keystoreJKS, version: 2}
	k.entries = append(k.entries,
		keystoreEntry{alias: "", cert: local, when: time.Now()},
		keystoreEntry{alias: "", cert: example, when: time.Now()})
	if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("JKS: two empty aliases accepted: %v", err)
	}

	if _, err := exec.LookPath("keytool"); err == nil {
		// JKS: a private-key entry under the empty alias, then a new trusted
		// entry with the empty alias.
		p := filepath.Join(t.TempDir(), "empty.jks")
		if out, err := runKeytool(t, "-genkeypair", "-alias", "", "-keystore", p, "-storetype", "JKS", "-storepass", "changeit", "-keypass", "changeit", "-dname", "CN=k", "-keyalg", "RSA", "-validity", "30"); err != nil {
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
		if _, err := k.encode("changeit"); err != nil {
			t.Fatalf("JKS unchanged rewrite: %v", err)
		}
		k.entries = append(k.entries, keystoreEntry{alias: "", cert: local, when: time.Now()})
		if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
			t.Errorf("JKS: trusted entry under the private key's empty alias accepted: %v", err)
		}
	}

	// PKCS#12: new entries always get an explicit friendlyName, so two empty
	// aliases collide.
	k = &parsedKeystore{format: keystorePKCS12}
	k.entries = append(k.entries,
		keystoreEntry{alias: "", cert: local, when: time.Now()},
		keystoreEntry{alias: "", cert: example, when: time.Now()})
	if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("PKCS#12: two explicit empty aliases accepted: %v", err)
	}

	// PKCS#12: bags without a friendlyName get numeric aliases from Java and
	// do not collide with each other, but an explicit name can collide with
	// a generated one.
	anon := opensslAnonymousPKCS12(t, local, example)
	if anon == nil {
		return
	}
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 2 || k.entries[0].aliasPresent || k.entries[1].aliasPresent {
		t.Fatalf("anonymous entries: %d, present %v %v", len(k.entries), k.entries[0].aliasPresent, k.entries[1].aliasPresent)
	}
	if _, err := k.encode("changeit"); err != nil {
		t.Fatalf("anonymous unchanged rewrite: %v", err)
	}
	k.entries = append(k.entries, keystoreEntry{alias: "2", cert: codecLotsCert(t), when: time.Now()})
	if _, err := k.encode("changeit"); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("PKCS#12: explicit alias \"2\" accepted beside the unnamed entry Java loads as \"2\": %v", err)
	}
	k.entries[len(k.entries)-1].alias = "3"
	if _, err := k.encode("changeit"); err != nil {
		t.Errorf("PKCS#12: alias \"3\" beside two unnamed entries: %v", err)
	}
}

// opensslAnonymousPKCS12 builds a PKCS#12 trust store whose trusted
// certificate bags have no friendlyName, or returns nil after skipping.
func opensslAnonymousPKCS12(t *testing.T, certs ...*x509.Certificate) []byte {
	t.Helper()
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.pem")
	var pems []byte
	for _, c := range certs {
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(bundle, pems, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "anon.p12")
	cmd := exec.Command("openssl", "pkcs12", "-export", "-nokeys", "-in", bundle, "-out", out, "-passout", "pass:changeit", "-jdktrust", "anyExtendedKeyUsage") //nolint:gosec // builds a test keystore
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("openssl cannot build an anonymous PKCS#12: %v: %s", err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func keytoolAliases(t *testing.T, data []byte) map[string]string {
	t.Helper()
	p := codecWrite(t, "list.p12", data)
	out, err := runKeytool(t, "-list", "-v", "-keystore", p, "-storepass", "changeit")
	if err != nil {
		t.Fatalf("keytool -list: %v: %s", err, out)
	}
	res := map[string]string{}
	alias := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Alias name: ") {
			alias = strings.TrimPrefix(line, "Alias name: ")
		}
		if strings.HasPrefix(line, "SHA256: ") {
			res[strings.ReplaceAll(strings.TrimPrefix(line, "SHA256: "), ":", "")] = alias
		}
	}
	return res
}

func TestKeystoreCodec_PKCS12UnnamedAliasesSurviveRemoval(t *testing.T) {
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	anon := opensslAnonymousPKCS12(t, local, example)
	if anon == nil {
		return
	}
	before := keytoolAliases(t, anon)
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 2 {
		t.Fatalf("entries %d", len(k.entries))
	}
	removed := strings.ToUpper(hex.EncodeToString(sha256Sum(k.entries[0].cert.Raw)))
	keptCert := strings.ToUpper(hex.EncodeToString(sha256Sum(k.entries[1].cert.Raw)))
	k.entries[0].cert = nil
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	after := keytoolAliases(t, out)
	if _, ok := after[removed]; ok {
		t.Error("removed unnamed entry is still present")
	}
	if before[keptCert] == "" || after[keptCert] != before[keptCert] {
		t.Errorf("retained unnamed entry alias changed from %q to %q", before[keptCert], after[keptCert])
	}
	k2, err := parseKeystore(out, "changeit")
	if err != nil || len(k2.entries) != 1 || !k2.entries[0].aliasPresent || k2.entries[0].alias != before[keptCert] {
		t.Fatalf("retained entry after rewrite: %v err %v", codecAliases(k2), err)
	}
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func TestKeystoreCodec_PKCS12DuplicateAnonymousBags(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	anon := opensslAnonymousPKCS12(t, local)
	if anon == nil {
		return
	}
	k, err := parseKeystore(anon, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 1 {
		t.Fatalf("entries %d", len(k.entries))
	}
	// Add a second copy of the same trusted bag.
	for i := range k.p12.bags {
		if k.p12.bags[i].modeled {
			dup := k.p12.bags[i]
			k.p12.bags = append(k.p12.bags[:i+1], append([]p12RawBag{dup}, k.p12.bags[i+1:]...)...)
			break
		}
	}
	e := k.entries[0]
	k.entries = append(k.entries, e)
	countBags := func(k *parsedKeystore) int {
		n := 0
		for _, p := range k.p12.plain {
			n += bytes.Count(p, local.Raw)
		}
		return n
	}
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := parseKeystore(out, "changeit")
	if err != nil || len(k2.entries) != 2 || countBags(k2) != 2 {
		t.Fatalf("unchanged duplicate bags: entries %d err %v", len(k2.entries), err)
	}
	// Clearing one of the two identical entries removes only one bag.
	k2.entries[0].cert = nil
	out, err = k2.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	k3, err := parseKeystore(out, "changeit")
	if err != nil || len(k3.entries) != 1 || countBags(k3) != 1 {
		t.Fatalf("after clearing one duplicate: entries %d err %v", len(k3.entries), err)
	}
}
