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

package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/allowlist/gen"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestDropP256CAs(t *testing.T) {
	now := time.Now()
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mustStrictCert(t, &p256Key.PublicKey, p256Key, "Drop P256 CA", true, now, nil)
	leaf := mustStrictCert(t, &p256Key.PublicKey, p256Key, "Keep P256 Leaf", false, now, p256CA)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384CA := mustStrictCert(t, &p384Key.PublicKey, p384Key, "Keep P384 CA", true, now, nil)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mustStrictCert(t, &rsaKey.PublicKey, rsaKey, "Keep RSA CA", true, now, nil)

	p256FP := certutil.GetHexSHA256Fingerprint(*p256CA)
	var buf bytes.Buffer
	kept, err := dropP256CAs(&buf, []*gen.CA{
		{Certificate: p256CA, Fingerprint: p256FP, DNSNames: []string{"p256.example"}},
		{Certificate: leaf, Fingerprint: certutil.GetHexSHA256Fingerprint(*leaf), DNSNames: []string{"leaf.example"}},
		{Certificate: p384CA, Fingerprint: certutil.GetHexSHA256Fingerprint(*p384CA), DNSNames: []string{"p384.example"}},
		{Certificate: rsaCA, Fingerprint: certutil.GetHexSHA256Fingerprint(*rsaCA), DNSNames: []string{"rsa.example"}},
		nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 3 {
		t.Fatalf("kept %d, want 3", len(kept))
	}
	for _, ca := range kept {
		if certutil.HasECDSAP256CAKey(ca.Certificate) {
			t.Fatalf("kept P-256 CA %s", ca.Certificate.Subject.CommonName)
		}
	}
	note := buf.String()
	if !strings.Contains(note, "NOTE: skipping P-256 CA certificate Drop P256 CA") {
		t.Fatalf("note = %q", note)
	}
	if !strings.Contains(note, "sha256="+p256FP) {
		t.Fatalf("note = %q", note)
	}
	if strings.Contains(note, "Keep P256 Leaf") || strings.Contains(note, "Keep P384 CA") || strings.Contains(note, "Keep RSA CA") {
		t.Fatalf("note mentioned a kept certificate: %q", note)
	}

	al := allowlist.FromCertificates([]*x509.Certificate{kept[0].Certificate, kept[1].Certificate, kept[2].Certificate})
	for _, fp := range al.Fingerprints {
		if fp == p256FP {
			t.Fatal("generated allowlist contains the P-256 CA")
		}
	}
}

func TestDropP256CAsDefaultOffLeavesThem(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := mustStrictCert(t, &key.PublicKey, key, "Stay P256 CA", true, now, nil)
	// Without calling dropP256CAs, FromCertificates includes the cert.
	al := allowlist.FromCertificates([]*x509.Certificate{ca})
	if !al.Matches(ca) {
		t.Fatal("default generated allowlist rejected the P-256 CA")
	}
	if al.WithStrict(true).Matches(ca) {
		t.Fatal("strict matching did not drop the generated P-256 CA")
	}
}

func mustStrictCert(t *testing.T, pub, signer any, cn string, isCA bool, now time.Time, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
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
