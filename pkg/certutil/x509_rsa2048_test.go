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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHasRSA2048CAKey(t *testing.T) {
	t.Parallel()
	now := time.Now()

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := mintCert(t, &rsa2048.PublicKey, rsa2048, "rsa-2048-ca", true, now, nil)
	if !HasRSA2048CAKey(ca) {
		t.Fatal("RSA-2048 CA should be detected")
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mintCert(t, &leafKey.PublicKey, rsa2048, "rsa-2048-leaf", false, now, ca)
	if HasRSA2048CAKey(leaf) {
		t.Fatal("RSA-2048 leaf should not be detected")
	}

	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	bigCA := mintCert(t, &rsa3072.PublicKey, rsa3072, "rsa-3072-ca", true, now, nil)
	if HasRSA2048CAKey(bigCA) {
		t.Fatal("RSA-3072 CA should not be detected")
	}

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mintCert(t, &p256Key.PublicKey, p256Key, "p256-ca-for-rsa-check", true, now, nil)
	if HasRSA2048CAKey(p256CA) {
		t.Fatal("P-256 CA should not be detected as RSA-2048")
	}

	if HasRSA2048CAKey(nil) {
		t.Fatal("nil cert")
	}
}

func TestHasRSA2048CAKey_shippedRoots(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e": "Amazon Root CA 1",
		"3c5f81fea5fab82c64bfa2eaecafcde8e077fc8620a7cae537163df36edbf378": "Microsec e-Szigno Root CA 2009",
	}
	pem, err := os.ReadFile(filepath.Join("..", "..", "pkg", "store", "chrome_root_store.pem"))
	if err != nil {
		t.Fatal(err)
	}
	parsed := ParsePEMResult(pem)
	if parsed.Skipped != 0 {
		t.Fatalf("chrome pem skipped %d", parsed.Skipped)
	}
	found := 0
	for _, cert := range parsed.Certs {
		fp := strings.ToLower(GetHexSHA256Fingerprint(*cert))
		name, ok := want[fp]
		if !ok {
			continue
		}
		found++
		if !HasRSA2048CAKey(cert) {
			algo, bits := PublicKeyInfo(cert)
			t.Fatalf("%s is a shipped RSA-2048 CA but HasRSA2048CAKey is false (key=%s-%d IsCA=%v)", name, algo, bits, cert.IsCA)
		}
		if cert.Subject.CommonName != name {
			t.Fatalf("fingerprint %s is CN %q, want %s", fp, cert.Subject.CommonName, name)
		}
	}
	if found != len(want) {
		t.Fatalf("found %d shipped RSA-2048 roots, want %d", found, len(want))
	}
}
