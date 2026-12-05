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

package certutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHasECDSAP256CAKey(t *testing.T) {
	t.Parallel()
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mintCert(t, &caKey.PublicKey, caKey, "p256-ca", true, now, nil)
	if !HasECDSAP256CAKey(p256CA) {
		t.Fatal("P-256 CA should be detected")
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Leaf := mintCert(t, &leafKey.PublicKey, caKey, "p256-leaf", false, now, p256CA)
	if HasECDSAP256CAKey(p256Leaf) {
		t.Fatal("P-256 leaf should not be detected")
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384CA := mintCert(t, &p384Key.PublicKey, p384Key, "p384-ca", true, now, nil)
	if HasECDSAP256CAKey(p384CA) {
		t.Fatal("P-384 CA should not be detected")
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mintCert(t, &rsaPriv.PublicKey, rsaPriv, "rsa-ca", true, now, nil)
	if HasECDSAP256CAKey(rsaCA) {
		t.Fatal("RSA CA should not be detected")
	}

	if HasECDSAP256CAKey(nil) {
		t.Fatal("nil cert")
	}
}

func TestHasECDSAP256CAKey_fallbackNegativeSerial(t *testing.T) {
	t.Parallel()
	now := time.Now()

	neg, err := os.ReadFile("../../testdata/negative-serial.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(neg)
	if block == nil {
		t.Fatal("negative-serial.pem: no PEM block")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err == nil {
		t.Skip("crypto/x509 accepted a negative serial; cannot exercise fallback on this toolchain")
	} else if !strings.Contains(err.Error(), "negative serial") {
		t.Fatalf("expected negative serial parse error, got %v", err)
	}
	ca, err := ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !HasECDSAP256CAKey(ca) {
		t.Fatal("fallback-parsed negative-serial P-256 CA was not classified")
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parent := mintCert(t, &caKey.PublicKey, caKey, "fallback-p256-ca", true, now, nil)
	leaf := mintCert(t, &leafKey.PublicKey, caKey, "fallback-p256-leaf", false, now, parent)
	if HasECDSAP256CAKey(leaf) {
		t.Fatal("P-256 leaf should not be detected before the serial rewrite")
	}
	der := negativeSerialDER(t, leaf.Raw)
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Skip("crypto/x509 accepted a negative serial; cannot exercise fallback on this toolchain")
	} else if !strings.Contains(err.Error(), "negative serial") {
		t.Fatalf("expected negative serial parse error, got %v", err)
	}
	got, err := ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if got.IsCA || !got.BasicConstraintsValid {
		t.Fatalf("fallback leaf IsCA=%v BasicConstraintsValid=%v", got.IsCA, got.BasicConstraintsValid)
	}
	if got.PublicKey == nil {
		t.Fatal("fallback leaf PublicKey is nil")
	}
	if HasECDSAP256CAKey(got) {
		t.Fatal("fallback-parsed P-256 leaf was classified as a P-256 CA")
	}
}

func mintCert(t *testing.T, pub, signer any, cn string, isCA bool, now time.Time, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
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
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
