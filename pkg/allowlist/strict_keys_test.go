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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestMatchesStrictKeysRSA2048CA(t *testing.T) {
	t.Parallel()
	now := time.Now()

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintP256TestCert(t, &rsa2048.PublicKey, rsa2048, "strict-keys-rsa-2048-ca", true, now, nil)
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mintP256TestCert(t, &leafKey.PublicKey, rsa2048, "strict-keys-rsa-2048-leaf", false, now, ca)
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072CA := mintP256TestCert(t, &rsa3072.PublicKey, rsa3072, "strict-keys-rsa-3072-ca", true, now, nil)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mintP256TestCert(t, &p256Key.PublicKey, p256Key, "strict-keys-p256-ca", true, now, nil)

	fps := []string{
		certutil.GetHexSHA256Fingerprint(*ca),
		certutil.GetHexSHA256Fingerprint(*leaf),
		certutil.GetHexSHA256Fingerprint(*rsa3072CA),
		certutil.GetHexSHA256Fingerprint(*p256CA),
	}
	plain := Allowlist{Fingerprints: fps}
	strictKeys := plain.WithStrictKeys(true)

	if !plain.Matches(ca) {
		t.Fatal("default Matches rejected a named RSA-2048 CA")
	}
	if strictKeys.Matches(ca) {
		t.Fatal("strict-keys Matches allowed a named RSA-2048 CA")
	}
	if !strictKeys.Named(ca) {
		t.Fatal("strict-keys Named missed a listed RSA-2048 CA")
	}
	if !strictKeys.Matches(leaf) {
		t.Fatal("strict-keys Matches rejected a named RSA-2048 leaf")
	}
	if !strictKeys.Matches(rsa3072CA) {
		t.Fatal("strict-keys Matches rejected a named RSA-3072 CA")
	}
	if !strictKeys.Matches(p256CA) {
		t.Fatal("strict-keys Matches rejected a named P-256 CA")
	}
	if plain.WithStrict(true).Matches(p256CA) {
		t.Fatal("strict Matches allowed a named P-256 CA")
	}
	both := plain.WithStrict(true).WithStrictKeys(true)
	if both.Matches(ca) || both.Matches(p256CA) {
		t.Fatal("combined strict modes kept a P-256 or RSA-2048 CA")
	}
	if !both.Matches(leaf) || !both.Matches(rsa3072CA) {
		t.Fatal("combined strict modes dropped a leaf or RSA-3072 CA")
	}
}

func TestMatchesStrictKeysShippedRSA2048Roots(t *testing.T) {
	t.Parallel()
	want := map[string]bool{
		"8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e": true,
		"3c5f81fea5fab82c64bfa2eaecafcde8e077fc8620a7cae537163df36edbf378": true,
	}
	body, err := os.ReadFile(filepath.Join("..", "..", "pkg", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	chrome := certutil.ParsePEMResult(body)
	var fps []string
	var roots []*x509.Certificate
	for _, cert := range chrome.Certs {
		fp := strings.ToLower(certutil.GetHexSHA256Fingerprint(*cert))
		if !want[fp] {
			continue
		}
		fps = append(fps, fp)
		roots = append(roots, cert)
	}
	if len(roots) != 2 {
		t.Fatalf("shipped RSA-2048 roots=%d, want 2", len(roots))
	}
	plain := Allowlist{Fingerprints: fps}
	strictKeys := plain.WithStrictKeys(true)
	for _, cert := range roots {
		if !plain.Matches(cert) {
			t.Fatalf("default Matches rejected shipped root %s", cert.Subject)
		}
		if strictKeys.Matches(cert) {
			t.Fatalf("strict-keys Matches allowed shipped RSA-2048 root %s", cert.Subject)
		}
		if !certutil.HasRSA2048CAKey(cert) {
			t.Fatalf("shipped root %s is not an RSA-2048 CA", cert.Subject)
		}
	}
}

func TestWithStrictKeysNotSerialized(t *testing.T) {
	t.Parallel()
	now := time.Now()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintP256TestCert(t, &key.PublicKey, key, "strict-keys-roundtrip-ca", true, now, nil)
	fp := certutil.GetHexSHA256Fingerprint(*ca)
	path := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := (Allowlist{Fingerprints: []string{fp}}).WithStrictKeys(true).ToFile(path); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "strict") {
		t.Fatalf("allowlist file stored strict-keys: %s", body)
	}
	loaded, err := FromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.StrictKeys() {
		t.Fatal("FromFile enabled strict-keys")
	}
	if !loaded.Matches(ca) {
		t.Fatal("reloaded allowlist rejected the named RSA-2048 CA")
	}
}
