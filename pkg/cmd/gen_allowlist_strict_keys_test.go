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
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/allowlist/gen"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestDropRSA2048CAs(t *testing.T) {
	now := time.Now()
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mustStrictCert(t, &rsa2048.PublicKey, rsa2048, "Drop RSA2048 CA", true, now, nil)
	leaf := mustStrictCert(t, &rsa2048.PublicKey, rsa2048, "Keep RSA2048 Leaf", false, now, rsaCA)
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072CA := mustStrictCert(t, &rsa3072.PublicKey, rsa3072, "Keep RSA3072 CA", true, now, nil)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mustStrictCert(t, &p256Key.PublicKey, p256Key, "Keep P256 CA", true, now, nil)

	rsaFP := certutil.GetHexSHA256Fingerprint(*rsaCA)
	var buf bytes.Buffer
	kept, err := dropRSA2048CAs(&buf, []*gen.CA{
		{Certificate: rsaCA, Fingerprint: rsaFP, DNSNames: []string{"rsa.example"}},
		{Certificate: leaf, Fingerprint: certutil.GetHexSHA256Fingerprint(*leaf), DNSNames: []string{"leaf.example"}},
		{Certificate: rsa3072CA, Fingerprint: certutil.GetHexSHA256Fingerprint(*rsa3072CA), DNSNames: []string{"rsa3072.example"}},
		{Certificate: p256CA, Fingerprint: certutil.GetHexSHA256Fingerprint(*p256CA), DNSNames: []string{"p256.example"}},
		nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 3 {
		t.Fatalf("kept %d, want 3", len(kept))
	}
	for _, ca := range kept {
		if certutil.HasRSA2048CAKey(ca.Certificate) {
			t.Fatalf("kept RSA-2048 CA %s", ca.Certificate.Subject.CommonName)
		}
	}
	note := buf.String()
	if !strings.Contains(note, "NOTE: skipping RSA-2048 CA certificate Drop RSA2048 CA") || !strings.Contains(note, "sha256="+rsaFP) {
		t.Fatalf("note = %q", note)
	}
	if strings.Contains(note, "Keep RSA2048 Leaf") || strings.Contains(note, "Keep RSA3072 CA") || strings.Contains(note, "Keep P256 CA") {
		t.Fatalf("note mentioned a kept certificate: %q", note)
	}
	al := allowlist.FromCertificates([]*x509.Certificate{kept[0].Certificate, kept[1].Certificate, kept[2].Certificate})
	for _, fp := range al.Fingerprints {
		if fp == rsaFP {
			t.Fatal("generated allowlist contains the RSA-2048 CA")
		}
	}
}
