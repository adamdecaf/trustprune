// Copyright 2026 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package allowlist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestMatchesStrictP256CA(t *testing.T) {
	t.Parallel()
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintP256TestCert(t, &caKey.PublicKey, caKey, "strict-p256-ca", true, now, nil)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mintP256TestCert(t, &leafKey.PublicKey, caKey, "strict-p256-leaf", false, now, ca)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384 := mintP256TestCert(t, &p384Key.PublicKey, p384Key, "strict-p384-ca", true, now, nil)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mintP256TestCert(t, &rsaKey.PublicKey, rsaKey, "strict-rsa-ca", true, now, nil)

	fps := []string{
		certutil.GetHexSHA256Fingerprint(*ca),
		certutil.GetHexSHA256Fingerprint(*leaf),
		certutil.GetHexSHA256Fingerprint(*p384),
		certutil.GetHexSHA256Fingerprint(*rsaCA),
	}
	plain := Allowlist{Fingerprints: fps}
	strict := plain.WithStrict(true)

	if !plain.Matches(ca) {
		t.Fatal("default Matches rejected a named P-256 CA")
	}
	if strict.Matches(ca) {
		t.Fatal("strict Matches allowed a named P-256 CA")
	}
	if !strict.Named(ca) {
		t.Fatal("strict Named missed a listed P-256 CA")
	}
	if !strict.Matches(leaf) {
		t.Fatal("strict Matches rejected a named P-256 leaf")
	}
	if !strict.Matches(p384) {
		t.Fatal("strict Matches rejected a named P-384 CA")
	}
	if !strict.Matches(rsaCA) {
		t.Fatal("strict Matches rejected a named RSA CA")
	}
	if strict.Matches(nil) {
		t.Fatal("strict Matches allowed a nil certificate")
	}

	// Country-only listing is also dropped for a P-256 CA.
	caUS := mintP256TestCertCountry(t, &caKey.PublicKey, caKey, "strict-p256-us", "US", true, now, nil)
	if !(Allowlist{Countries: []string{"US"}}).Matches(caUS) {
		t.Fatal("country allowlist missed the P-256 CA")
	}
	if (Allowlist{Countries: []string{"US"}}).WithStrict(true).Matches(caUS) {
		t.Fatal("strict country allowlist kept a P-256 CA")
	}
}

func TestMatchesStrictShippedP256Roots(t *testing.T) {
	t.Parallel()
	rootFPs := p256CSVRootFingerprints(t)

	chromePEM, err := os.ReadFile(filepath.Join("..", "..", "pkg", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	chrome := certutil.ParsePEMResult(chromePEM)
	if chrome.Skipped != 0 {
		t.Fatal(chrome.Skipped)
	}

	var fps []string
	var roots []*x509.Certificate
	for _, cert := range chrome.Certs {
		fp := strings.ToLower(certutil.GetHexSHA256Fingerprint(*cert))
		if !rootFPs[fp] {
			continue
		}
		fps = append(fps, fp)
		roots = append(roots, cert)
	}
	if len(roots) != 3 {
		t.Fatalf("shipped P-256 roots=%d, want 3", len(roots))
	}

	plain := Allowlist{Fingerprints: fps}
	strict := plain.WithStrict(true)
	for _, cert := range roots {
		if !plain.Matches(cert) {
			t.Fatalf("default Matches rejected shipped root %s", cert.Subject)
		}
		if strict.Matches(cert) {
			t.Fatalf("strict Matches allowed shipped P-256 root %s", cert.Subject)
		}
		if !certutil.HasECDSAP256CAKey(cert) {
			t.Fatalf("shipped CSV root %s is not a P-256 CA", cert.Subject)
		}
	}
}

func TestWithStrictNotSerialized(t *testing.T) {
	t.Parallel()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintP256TestCert(t, &key.PublicKey, key, "strict-roundtrip-ca", true, now, nil)
	fp := certutil.GetHexSHA256Fingerprint(*ca)
	path := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := (Allowlist{Fingerprints: []string{fp}}).WithStrict(true).ToFile(path); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "strict") {
		t.Fatalf("allowlist file stored strict: %s", body)
	}
	loaded, err := FromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Strict() {
		t.Fatal("FromFile enabled strict")
	}
	if !loaded.Matches(ca) {
		t.Fatal("reloaded allowlist rejected the named P-256 CA")
	}
}

func mintP256TestCertCountry(t *testing.T, pub, signer any, cn, country string, isCA bool, now time.Time, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: cn, Country: []string{country}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	issuer := parent
	if issuer == nil {
		issuer = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
