// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package store

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// opensslPKCS12 runs openssl pkcs12 -export and returns the file contents.
func opensslPKCS12(t *testing.T, args ...string) []byte {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	out := filepath.Join(t.TempDir(), "out.p12")
	cert := filepath.Join("..", "..", "testdata", "localcert.pem")
	full := append([]string{"pkcs12", "-export", "-in", cert, "-out", out, "-passout", "pass:secret"}, args...)
	if b, err := exec.Command("openssl", full...).CombinedOutput(); err != nil {
		t.Fatalf("openssl pkcs12: %v: %s", err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// testClientBundle builds a password-protected PKCS#12 client bundle that
// holds a freshly generated private key and its self-signed certificate.
func testClientBundle(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	cert := filepath.Join(dir, "cert.pem")
	out := filepath.Join(dir, "client.p12")
	if b, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=client", "-days", "30").CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v: %s", err, b)
	}
	if b, err := exec.Command("openssl", "pkcs12", "-export", "-in", cert, "-inkey", key, "-out", out, "-passout", "pass:secret").CombinedOutput(); err != nil {
		t.Fatalf("openssl pkcs12: %v: %s", err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDiscoverLockedPKCS12(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")
	lockedTrust := opensslPKCS12(t, "-nokeys")
	lockedClient := testClientBundle(t)

	root := t.TempDir()
	discoverWrite(t, root, "stores/locked.p12", lockedTrust)
	discoverWrite(t, root, "stores/locked.pfx", lockedTrust)
	discoverWrite(t, root, "stores/client.p12", lockedClient)
	discoverWrite(t, root, "stores/cacerts", lockedTrust)

	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]DiscoveredStore{}
	for _, s := range got {
		found[s.Path] = s
	}
	for _, p := range []string{"/stores/locked.p12", "/stores/locked.pfx", "/stores/cacerts"} {
		s, ok := found[p]
		if !ok {
			t.Errorf("%s: locked PKCS#12 truststore not listed", p)
			continue
		}
		if s.Kind != "pkcs12" || s.Certificates != nil {
			t.Errorf("%s: kind=%s certificates=%v, want pkcs12 and unknown count", p, s.Kind, s.Certificates)
		}
	}
	if _, ok := found["/stores/client.p12"]; ok {
		t.Errorf("/stores/client.p12: client bundle with a private key was listed")
	}
}

func TestLockedPKCS12MayBeTruststore(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")
	if !lockedPKCS12MayBeTruststore(opensslPKCS12(t, "-nokeys")) {
		t.Error("encrypted truststore: want possible truststore")
	}
	if lockedPKCS12MayBeTruststore(testClientBundle(t)) {
		t.Error("client bundle: want not a truststore")
	}
}

func TestDiscoverLockedPKCS12Keytool(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")
	if _, err := exec.LookPath("keytool"); err != nil {
		t.Skip("keytool not installed")
	}
	cert := filepath.Join("..", "..", "testdata", "localcert.pem")
	root := t.TempDir()
	trust := filepath.Join(root, "stores", "java-trust.p12")
	keys := filepath.Join(root, "stores", "java-client.p12")
	if err := os.MkdirAll(filepath.Dir(trust), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := runKeytool(t, "-importcert", "-noprompt", "-alias", "a", "-file", cert, "-keystore", trust, "-storetype", "PKCS12", "-storepass", "secret"); err != nil {
		t.Fatalf("keytool importcert: %v: %s", err, out)
	}
	if out, err := runKeytool(t, "-genkeypair", "-alias", "k", "-keystore", keys, "-storetype", "PKCS12", "-storepass", "secret", "-keypass", "secret", "-dname", "CN=k", "-keyalg", "RSA", "-validity", "30"); err != nil {
		t.Fatalf("keytool genkeypair: %v: %s", err, out)
	}
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]DiscoveredStore{}
	for _, s := range got {
		found[s.Path] = s
	}
	s, ok := found["/stores/java-trust.p12"]
	if !ok || s.Certificates != nil {
		t.Errorf("java-trust.p12: listed=%v store=%+v, want listed with unknown count", ok, s)
	}
	if _, ok := found["/stores/java-client.p12"]; ok {
		t.Errorf("java-client.p12: key store was listed")
	}
}

// probePFX wraps authenticated-safe items in a minimal PKCS#12 file.
func probePFX(items ...[]byte) []byte {
	authSafe := derSeq(items...)
	ci := derSeq(derOID(oidData), derExplicit0(derOctet(authSafe)))
	return derSeq(derInt(3), ci)
}

func TestDiscoverLockedPKCS12MalformedReadableContent(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")
	garbageSafe := derSeq(derOID(oidData), derExplicit0(derOctet([]byte{0x01})))
	emptyEncrypted := derSeq(derOID(oidEncryptedData))
	emptySafe := derSeq(derOID(oidData), derExplicit0(derOctet(derSeq())))

	// Test the helper directly: these probes carry no MAC, so through
	// DiscoverStores they would be rejected before the fallback runs.
	for name, data := range map[string][]byte{
		"garbage safe":    probePFX(garbageSafe),
		"empty encrypted": probePFX(emptyEncrypted),
		"empty safe":      probePFX(emptySafe),
	} {
		if !looksLikePKCS12(data) {
			t.Fatalf("%s: probe is not structurally PKCS#12", name)
		}
		if lockedPKCS12MayBeTruststore(data) {
			t.Errorf("%s: helper accepted malformed content", name)
		}
	}
	if !lockedPKCS12MayBeTruststore(opensslPKCS12(t, "-nokeys")) {
		t.Error("locked truststore: helper rejected it")
	}
}

// testTrustedCertBag returns a certBag holding testdata/localcert.pem with
// the trusted-usage attribute.
func testTrustedCertBag(t *testing.T) []byte {
	t.Helper()
	block, _ := pem.Decode(discoverRead(t, "localcert.pem"))
	if block == nil {
		t.Fatal("localcert.pem: no PEM block")
	}
	certBag := derSeq(derOID(oidX509Cert), derExplicit0(derOctet(block.Bytes)))
	return derSeq(derOID(oidCertBag), derExplicit0(certBag),
		derSet([][]byte{derSeq(derOID(oidTrustedUsage), derSet(nil))}))
}

func TestLockedPKCS12MalformedTrustedCertBag(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")
	attrs := derSet([][]byte{derSeq(derOID(oidTrustedUsage), derSet(nil))})
	badCert := derSeq(derOID(oidCertBag), derExplicit0(derSeq(derOID(oidX509Cert), derExplicit0(derOctet([]byte{0x01})))), attrs)
	notX509 := derSeq(derOID(oidCertBag), derExplicit0(derSeq(derOID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 2}), derExplicit0(derOctet([]byte("x"))))), attrs)
	safe := func(bags ...[]byte) []byte {
		return derSeq(derOID(oidData), derExplicit0(derOctet(derSeq(bags...))))
	}
	trailing := derSeq(append(derOID(oidSafeContentsBag), derExplicit0(append(derSeq(testTrustedCertBag(t)), 0x01))...))

	if !lockedPKCS12MayBeTruststore(probePFX(safe(testTrustedCertBag(t)))) {
		t.Error("valid trusted certBag: want possible truststore")
	}
	for name, data := range map[string][]byte{
		"unparseable certificate":  probePFX(safe(badCert)),
		"non-X.509 certBag":        probePFX(safe(notX509)),
		"trailing nested bytes":    probePFX(safe(trailing)),
		"empty authenticated safe": probePFX(),
	} {
		if lockedPKCS12MayBeTruststore(data) {
			t.Errorf("%s: want not a truststore", name)
		}
	}
}

// nestedSafeContentsBag wraps bags in a safeContentsBag.
func nestedSafeContentsBag(bags ...[]byte) []byte {
	return derSeq(derOID(oidSafeContentsBag), derExplicit0(derSeq(bags...)))
}

func TestLockedPKCS12NestedKeyBag(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")
	trustedCert := testTrustedCertBag(t)
	keyBag := derSeq(derOID(oidShroudedKeyBag), derExplicit0(derSeq()))
	safe := func(bags ...[]byte) []byte {
		return derSeq(derOID(oidData), derExplicit0(derOctet(derSeq(bags...))))
	}

	if !lockedPKCS12MayBeTruststore(probePFX(safe(trustedCert, nestedSafeContentsBag(trustedCert)))) {
		t.Error("nested trusted certificate without a key: want possible truststore")
	}
	if lockedPKCS12MayBeTruststore(probePFX(safe(trustedCert, nestedSafeContentsBag(keyBag)))) {
		t.Error("key bag nested one level: want not a truststore")
	}
	if lockedPKCS12MayBeTruststore(probePFX(safe(trustedCert, nestedSafeContentsBag(nestedSafeContentsBag(keyBag))))) {
		t.Error("key bag nested two levels: want not a truststore")
	}
	// Key-free fixtures, so only the depth guard decides the result.
	atLimit := trustedCert
	for i := 0; i < lockedPKCS12MaxNesting; i++ {
		atLimit = nestedSafeContentsBag(atLimit)
	}
	if !lockedPKCS12MayBeTruststore(probePFX(safe(atLimit))) {
		t.Error("trusted certificate nested at the depth limit: want possible truststore")
	}
	if lockedPKCS12MayBeTruststore(probePFX(safe(nestedSafeContentsBag(atLimit)))) {
		t.Error("trusted certificate nested past the depth limit: want not a truststore")
	}
}

func TestDiscoverLockedPKCS12MalformedTrustedCertBag(t *testing.T) {
	t.Setenv(javaStorePassEnv, "")

	// The MAC makes the fixtures fail with a password error when discovery
	// does not know the password, which is what reaches the locked fallback.
	locked := func(bag []byte) []byte {
		authSafe := derSeq(derSeq(derOID(oidData), derExplicit0(derOctet(derSeq(bag)))))
		salt := []byte("0123456789abcdef")
		mac := pkcs12MAC(sha256.New, bmpPassword("secret"), salt, authSafe, 1)
		macData := derSeq(derSeq(derSeq(derOID(oidSHA256)), derOctet(mac)), derOctet(salt), derInt(1))
		return derSeq(derInt(3), derSeq(derOID(oidData), derExplicit0(derOctet(authSafe))), macData)
	}

	attrs := derSet([][]byte{derSeq(derOID(oidTrustedUsage), derSet(nil))})
	badCert := derSeq(derOID(oidCertBag), derExplicit0(derSeq(derOID(oidX509Cert), derExplicit0(derOctet([]byte{0x01})))), attrs)
	valid := locked(testTrustedCertBag(t))
	malformed := locked(badCert)

	k, err := parsePKCS12(valid, "secret")
	if err != nil || len(k.entries) != 1 {
		t.Fatalf("valid trusted bag with its password: keystore=%+v err=%v, want one entry", k, err)
	}
	for name, data := range map[string][]byte{"valid": valid, "malformed": malformed} {
		for _, pw := range []string{defaultKeystorePassword, ""} {
			if _, err := parsePKCS12(data, pw); !errors.Is(err, errKeystorePassword) {
				t.Fatalf("%s with password %q: err=%v, want password error", name, pw, err)
			}
		}
	}

	root := t.TempDir()
	discoverWrite(t, root, "stores/valid.p12", valid)
	discoverWrite(t, root, "stores/malformed.p12", malformed)
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]DiscoveredStore{}
	for _, s := range got {
		found[s.Path] = s
	}
	if s, ok := found["/stores/valid.p12"]; !ok {
		t.Error("/stores/valid.p12: valid trusted bag not listed")
	} else if s.Kind != DiscoverKindPKCS12 || s.Certificates != nil {
		t.Errorf("/stores/valid.p12: kind=%s certificates=%v, want pkcs12 and unknown count", s.Kind, s.Certificates)
	}
	if _, ok := found["/stores/malformed.p12"]; ok {
		t.Error("/stores/malformed.p12: malformed trusted bag was listed")
	}
}
