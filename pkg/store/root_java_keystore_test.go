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
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func codecCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name)) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", name)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func codecLotsCert(t *testing.T) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func writePEM(t *testing.T, dir, name string, c *x509.Certificate) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func keytoolPath(t *testing.T) string {
	t.Helper()
	kt, err := exec.LookPath("keytool")
	if err != nil {
		t.Skip("keytool not installed")
	}
	return kt
}

func runKeytool(t *testing.T, args ...string) (string, error) {
	t.Helper()
	kt := keytoolPath(t)
	// Force English output so tests can parse labels such as "Alias name:"
	// even when the JVM's default locale is not English.
	args = append([]string{"-J-Duser.language=en", "-J-Duser.country=US"}, args...)
	b, err := exec.Command(kt, args...).CombinedOutput() //nolint:gosec // test keystore tool
	return string(b), err
}

// keytoolImport adds cert under alias to the keystore at path.
func keytoolImport(t *testing.T, path, format, password, alias string, cert *x509.Certificate) {
	t.Helper()
	// The PEM file name stays ASCII: Windows cannot open a path that holds
	// characters outside the active code page, such as an emoji in the alias.
	p := writePEM(t, filepath.Dir(path), "importcert.pem", cert)
	args := []string{"-importcert", "-noprompt", "-keystore", path, "-storepass", password, "-alias", alias, "-file", p}
	if format != "" {
		args = append(args, "-storetype", format)
	}
	if out, err := runKeytool(t, args...); err != nil {
		t.Fatalf("keytool import: %v: %s", err, out)
	}
}

// keytoolCheck lists path with keytool and requires exit 0 and every alias.
// keytool exits 1 when it cannot look up an entry it counted, so the exit
// code is checked.
func keytoolCheck(t *testing.T, path, password string, aliases ...string) {
	t.Helper()
	if _, err := exec.LookPath("keytool"); err != nil {
		return
	}
	out, err := runKeytool(t, "-list", "-keystore", path, "-storepass", password)
	if err != nil {
		t.Fatalf("keytool -list %s: %v: %s", path, err, out)
	}
	for _, a := range aliases {
		one, err := runKeytool(t, "-list", "-keystore", path, "-storepass", password, "-alias", a)
		if err != nil || !strings.Contains(strings.ToLower(one), strings.ToLower(a)) {
			t.Fatalf("keytool -list -alias %s: %v: %s", a, err, one)
		}
	}
}

func codecAliases(k *parsedKeystore) []string {
	var out []string
	for _, e := range k.entries {
		out = append(out, strings.ToLower(e.alias))
	}
	sort.Strings(out)
	return out
}

func codecWrite(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// encoderKeystore builds a keystore with the in-process encoder.
func encoderKeystore(t *testing.T, format keystoreFormat, password string, aliases []string, certs []*x509.Certificate) []byte {
	t.Helper()
	k := &parsedKeystore{format: format, version: 2}
	for i := range certs {
		k.entries = append(k.entries, keystoreEntry{alias: aliases[i], cert: certs[i], when: time.Now()})
		if format == keystoreJKS {
			k.order = append(k.order, jksSlot{idx: i})
		}
	}
	data, err := k.encode(password)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestKeystoreCodec_RoundTrip(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	lots := codecLotsCert(t)
	type source struct {
		name string
		make func(t *testing.T, format string) []byte
	}
	sources := []source{
		{"keytool", func(t *testing.T, format string) []byte {
			keytoolPath(t)
			p := filepath.Join(t.TempDir(), "cacerts")
			keytoolImport(t, p, format, "changeit", "local", local)
			keytoolImport(t, p, "", "changeit", "example", example)
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}},
		{"encoder", func(t *testing.T, format string) []byte {
			f := keystoreJKS
			if format == "PKCS12" {
				f = keystorePKCS12
			}
			return encoderKeystore(t, f, "changeit", []string{"local", "example"}, []*x509.Certificate{local, example})
		}},
	}
	for _, format := range []string{"JKS", "PKCS12"} {
		for _, src := range sources {
			t.Run(format+"/"+src.name, func(t *testing.T) {
				data := src.make(t, format)
				want := keystoreJKS
				if format == "PKCS12" {
					want = keystorePKCS12
				}
				if got := detectKeystoreFormat(data); got != want {
					t.Fatalf("detected format %d, want %d", got, want)
				}
				k, err := parseKeystore(data, "changeit")
				if err != nil {
					t.Fatal(err)
				}
				if k.format != want || strings.Join(codecAliases(k), ",") != "example,local" || len(k.certificates()) != 2 {
					t.Fatalf("parsed format %d aliases %v", k.format, codecAliases(k))
				}
				for _, c := range k.certificates() {
					if !c.Equal(local) && !c.Equal(example) {
						t.Fatalf("unexpected certificate %s", c.Subject)
					}
				}

				// unchanged round trip
				out, err := k.encode("changeit")
				if err != nil {
					t.Fatal(err)
				}
				k2, err := parseKeystore(out, "changeit")
				if err != nil || strings.Join(codecAliases(k2), ",") != "example,local" || k2.format != want {
					t.Fatalf("round trip: aliases %v err %v", codecAliases(k2), err)
				}
				keytoolCheck(t, codecWrite(t, "rt", out), "changeit", "local", "example")

				// remove one entry
				for i := range k2.entries {
					if strings.EqualFold(k2.entries[i].alias, "example") {
						k2.entries[i].cert = nil
					}
				}
				one, err := k2.encode("changeit")
				if err != nil {
					t.Fatal(err)
				}
				k3, err := parseKeystore(one, "changeit")
				if err != nil || strings.Join(codecAliases(k3), ",") != "local" {
					t.Fatalf("after removal: aliases %v err %v", codecAliases(k3), err)
				}
				keytoolCheck(t, codecWrite(t, "one", one), "changeit", "local")

				// add an entry whose alias has upper-case letters and parentheses
				k3.entries = append(k3.entries, keystoreEntry{alias: "Entrust.net_Certification_Authority_(2048)", cert: lots, when: time.Now()})
				added, err := k3.encode("changeit")
				if err != nil {
					t.Fatal(err)
				}
				k4, err := parseKeystore(added, "changeit")
				wantAliases := "entrust.net_certification_authority_(2048),local"
				if format == "PKCS12" {
					wantAliases = "Entrust.net_Certification_Authority_(2048),local"
				}
				got := codecAliases(k4)
				if format == "PKCS12" {
					got = nil
					for _, e := range k4.entries {
						got = append(got, e.alias)
					}
					sort.Strings(got)
				}
				if err != nil || strings.Join(got, ",") != wantAliases {
					t.Fatalf("after add: aliases %v err %v", codecAliases(k4), err)
				}
				if len(k4.entries) != 2 {
					t.Fatalf("after add: %d entries", len(k4.entries))
				}
				keytoolCheck(t, codecWrite(t, "added", added), "changeit", "local", "Entrust.net_Certification_Authority_(2048)")

				// re-encode under a new password
				repw, err := k4.encode("another")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := parseKeystore(repw, "another"); err != nil {
					t.Fatalf("new password: %v", err)
				}
				if _, err := parseKeystore(repw, "changeit"); !errors.Is(err, errKeystorePassword) {
					t.Fatalf("old password after change: %v", err)
				}
			})
		}
	}
}

func TestKeystoreCodec_WrongPassword(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	for _, f := range []keystoreFormat{keystoreJKS, keystorePKCS12} {
		data := encoderKeystore(t, f, "changeit", []string{"local"}, []*x509.Certificate{local})
		if _, err := parseKeystore(data, "wrong"); !errors.Is(err, errKeystorePassword) {
			t.Errorf("format %d: wrong password error %v", f, err)
		}
		if _, err := parseKeystore(data, ""); !errors.Is(err, errKeystorePassword) {
			t.Errorf("format %d: empty password error %v", f, err)
		}
		if _, err := parseKeystore(data, "changeit"); err != nil {
			t.Errorf("format %d: %v", f, err)
		}
	}
	if _, err := exec.LookPath("keytool"); err == nil {
		for _, format := range []string{"JKS", "PKCS12"} {
			p := filepath.Join(t.TempDir(), "cacerts")
			keytoolImport(t, p, format, "s3cret", "local", local)
			data, _ := os.ReadFile(p)
			if _, err := parseKeystore(data, "changeit"); !errors.Is(err, errKeystorePassword) {
				t.Errorf("%s from keytool: wrong password error %v", format, err)
			}
			if _, err := parseKeystore(data, "s3cret"); err != nil {
				t.Errorf("%s from keytool: %v", format, err)
			}
		}
	}
}

func TestKeystoreCodec_Malformed(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	jks := encoderKeystore(t, keystoreJKS, "changeit", []string{"local"}, []*x509.Certificate{local})
	p12 := encoderKeystore(t, keystorePKCS12, "changeit", []string{"local"}, []*x509.Certificate{local})

	bad := map[string][]byte{
		"empty":            {},
		"garbage":          []byte("not a keystore at all"),
		"jks magic only":   {0xfe, 0xed, 0xfe, 0xed},
		"jks truncated":    jks[:len(jks)/2],
		"jks no digest":    jks[:len(jks)-20],
		"pkcs12 truncated": p12[:len(p12)/2],
		"pkcs12 garbage":   append([]byte{0x30, 0x03}, 0x02, 0x01, 0x03),
	}
	for name, data := range bad {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", name, r)
				}
			}()
			if _, err := parseKeystore(data, "changeit"); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}()
	}
	if detectKeystoreFormat([]byte("xx")) != keystoreUnknown {
		t.Error("garbage detected as a keystore")
	}
	// unsupported JKS version
	v := append([]byte{}, jks...)
	binary.BigEndian.PutUint32(v[4:8], 3)
	if _, err := parseKeystore(v, "changeit"); err == nil {
		t.Error("JKS version 3 accepted")
	}
	// flipped certificate byte breaks the JKS digest
	tampered := append([]byte{}, jks...)
	tampered[len(tampered)-25] ^= 0xff
	if _, err := parseKeystore(tampered, "changeit"); err == nil {
		t.Error("tampered JKS accepted")
	}
	// flipped byte breaks the PKCS#12 MAC or decryption
	tp := append([]byte{}, p12...)
	tp[len(tp)-30] ^= 0xff
	if _, err := parseKeystore(tp, "changeit"); err == nil {
		t.Error("tampered PKCS#12 accepted")
	}
	// trailing bytes after the JKS digest
	if _, err := parseKeystore(append(append([]byte{}, jks...), 0), "changeit"); err == nil {
		t.Error("JKS with trailing bytes accepted")
	}
}

func TestKeystoreCodec_LegacyRC2(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.pem")
	var pems []byte
	for _, c := range []*x509.Certificate{local, example} {
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(bundle, pems, 0o644); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "legacy.p12")
	cmd := exec.Command("openssl", "pkcs12", "-export", "-legacy", "-nokeys", "-in", bundle, "-out", legacy, "-passout", "pass:changeit", "-macalg", "sha1", "-jdktrust", "anyExtendedKeyUsage") //nolint:gosec // builds a test keystore
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("openssl cannot build a legacy PKCS#12: %v: %s", err, out)
	}
	data, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatal(err)
	}
	k, err := parseKeystore(data, "changeit")
	if err != nil {
		t.Fatalf("legacy PKCS#12: %v", err)
	}
	if k.format != keystorePKCS12 {
		t.Fatalf("format %d", k.format)
	}
	check := func(name string, data []byte) {
		k, err := parseKeystore(data, "changeit")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		certs := k.certificates()
		if len(certs) != 2 || (!certs[0].Equal(local) && !certs[1].Equal(local)) || (!certs[0].Equal(example) && !certs[1].Equal(example)) {
			t.Fatalf("%s: got %d certificates, want local and example", name, len(certs))
		}
		if _, err := parseKeystore(data, "wrong"); !errors.Is(err, errKeystorePassword) {
			t.Fatalf("%s: wrong password error %v", name, err)
		}
		// openssl writes no friendlyName, so entries have an empty alias
		out, err := k.encode("changeit")
		if err != nil {
			t.Fatal(err)
		}
		k2, err := parseKeystore(out, "changeit")
		if err != nil || len(k2.entries) != 2 {
			t.Fatalf("%s round trip: %v", name, err)
		}
		keytoolCheck(t, codecWrite(t, name, out), "changeit")
	}
	check("rc2", data)

	// the legacy 3DES form needs a second KDF block for its 24-byte key
	des := filepath.Join(dir, "des.p12")
	cmd = exec.Command("openssl", "pkcs12", "-export", "-legacy", "-nokeys", "-in", bundle, "-out", des, "-passout", "pass:changeit", "-certpbe", "PBE-SHA1-3DES", "-jdktrust", "anyExtendedKeyUsage") //nolint:gosec // builds a test keystore
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl 3DES export: %v: %s", err, out)
	}
	data, err = os.ReadFile(des)
	if err != nil {
		t.Fatal(err)
	}
	check("des3", data)
}

// codecKeyEntryBytes returns the encoded private-key entries of a JKS
// keystore, or the key bags of a PKCS#12 keystore, in file order.
func codecKeyEntryBytes(t *testing.T, k *parsedKeystore) [][]byte {
	t.Helper()
	if k.format == keystoreJKS {
		return k.others
	}
	var out [][]byte
	for _, b := range k.p12.bags {
		var bag p12SafeBag
		if _, err := asn1.Unmarshal(b.raw.FullBytes, &bag); err != nil {
			t.Fatal(err)
		}
		if bag.ID.Equal(oidKeyBag) || bag.ID.Equal(oidShroudedKeyBag) {
			out = append(out, b.raw.FullBytes)
		}
	}
	return out
}

func TestKeystoreCodec_KeepsPrivateKeyEntries(t *testing.T) {
	keytoolPath(t)
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	for _, format := range []string{"JKS", "PKCS12"} {
		t.Run(format, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "ks")
			if out, err := runKeytool(t, "-genkeypair", "-alias", "k", "-keystore", p, "-storetype", format, "-storepass", "changeit", "-keypass", "changeit", "-dname", "CN=k", "-keyalg", "RSA", "-validity", "30"); err != nil {
				t.Fatalf("keytool genkeypair: %v: %s", err, out)
			}
			keytoolImport(t, p, "", "changeit", "local", local)
			data, _ := os.ReadFile(p)
			k, err := parseKeystore(data, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(codecAliases(k), ",") != "local" {
				t.Fatalf("trusted aliases %v", codecAliases(k))
			}
			k.entries = append(k.entries, keystoreEntry{alias: "example", cert: example, when: time.Now()})
			for i := range k.entries {
				if k.entries[i].alias == "local" {
					k.entries[i].cert = nil
				}
			}
			out, err := k.encode("changeit")
			if err != nil {
				t.Fatal(err)
			}
			dst := codecWrite(t, "ks", out)
			list, err := runKeytool(t, "-list", "-keystore", dst, "-storepass", "changeit")
			if err != nil {
				t.Fatalf("keytool -list: %v: %s", err, list)
			}
			if !strings.Contains(list, "PrivateKeyEntry") || strings.Contains(list, "local,") || !strings.Contains(list, "example,") {
				t.Fatalf("private key not kept or entries wrong:\n%s", list)
			}
			// keytool -list shows only metadata, so compare the preserved
			// private-key bytes of the rewritten keystore with the original.
			after, err := parseKeystore(out, "changeit")
			if err != nil {
				t.Fatalf("parse rewritten keystore: %v", err)
			}
			want, got := codecKeyEntryBytes(t, k), codecKeyEntryBytes(t, after)
			if len(want) == 0 {
				t.Fatal("original keystore has no private-key entry")
			}
			if len(got) != len(want) {
				t.Fatalf("rewritten keystore has %d private-key entries, want %d", len(got), len(want))
			}
			for i := range want {
				if !bytes.Equal(got[i], want[i]) {
					t.Errorf("private-key entry %d changed on rewrite", i)
				}
			}
		})
	}
}
