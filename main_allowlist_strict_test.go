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

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func TestCLIAllowlistStrict(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	now := time.Now()

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mintCLIStrictCert(t, &p256Key.PublicKey, p256Key, "CLI P256 CA", true, now, nil)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384CA := mintCLIStrictCert(t, &p384Key.PublicKey, p384Key, "CLI P384 CA", true, now, nil)

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	writeCLIPEM(t, bundle, p256CA, p384CA)
	backup := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle)
	if backup.code != 0 {
		t.Fatalf("backup code=%d stdout=%s stderr=%s", backup.code, backup.stdout, backup.stderr)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	al := allowlist.FromCertificates([]*x509.Certificate{p256CA, p384CA})
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	before := readTestFile(t, bundle)

	plain := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--dry-run")
	if plain.code != 0 {
		t.Fatalf("default dry-run code=%d stdout=%s stderr=%s", plain.code, plain.stdout, plain.stderr)
	}
	if strings.Contains(plain.stdout, "allowlisted but blocked (p256-ca=1)") {
		t.Fatalf("default dry-run dropped P-256 CA:\n%s", plain.stdout)
	}
	if !strings.Contains(plain.stdout, "dry-run: 2 kept, 0 removed") {
		t.Fatalf("default dry-run summary:\n%s", plain.stdout)
	}
	assertSameBytes(t, bundle, before)

	strict := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--strict", "--dry-run", "-v")
	if strict.code != 0 {
		t.Fatalf("strict dry-run code=%d stdout=%s stderr=%s", strict.code, strict.stdout, strict.stderr)
	}
	if !strings.Contains(strict.stdout, "allowlisted but blocked (p256-ca=1)") {
		t.Fatalf("strict dry-run missing blocked clause:\n%s", strict.stdout)
	}
	if !strings.Contains(strict.stdout, "dry-run: 1 kept, 1 removed") {
		t.Fatalf("strict dry-run summary:\n%s", strict.stdout)
	}
	reason, ok := verbosePlanReason(strict.stdout, "remove", "CLI P256 CA")
	if !ok {
		t.Fatalf("strict verbose dry-run has no remove row for CLI P256 CA:\n%s", strict.stdout)
	}
	if !strings.Contains(reason, "p256-ca") {
		t.Fatalf("strict verbose dry-run REASON cell for CLI P256 CA = %q, want p256-ca:\n%s", reason, strict.stdout)
	}
	assertSameBytes(t, bundle, before)

	named := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--drop-p256-ca", "--dry-run")
	if named.code != 0 {
		t.Fatalf("drop-p256-ca dry-run code=%d stdout=%s stderr=%s", named.code, named.stdout, named.stderr)
	}
	if !strings.Contains(named.stdout, "allowlisted but blocked (p256-ca=1)") {
		t.Fatalf("drop-p256-ca dry-run missing blocked clause:\n%s", named.stdout)
	}
	if !strings.Contains(named.stdout, "dry-run: 1 kept, 1 removed") {
		t.Fatalf("drop-p256-ca dry-run summary:\n%s", named.stdout)
	}
	assertSameBytes(t, bundle, before)

	apply := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--strict")
	if apply.code != 0 {
		t.Fatalf("strict apply code=%d stdout=%s stderr=%s", apply.code, apply.stdout, apply.stderr)
	}
	if !strings.Contains(apply.stdout, "1 removed, 1 kept") || !strings.Contains(apply.stdout, "allowlisted but blocked (p256-ca=1)") {
		t.Fatalf("strict apply stdout:\n%s", apply.stdout)
	}
	left, err := store.CertifiStoreAt(bundle).List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 {
		t.Fatalf("store has %d certificates, want 1", len(left))
	}
	if certutil.HasECDSAP256CAKey(left[0]) {
		t.Fatal("store still has the P-256 CA")
	}
	if certutil.GetHexSHA256Fingerprint(*left[0]) != certutil.GetHexSHA256Fingerprint(*p384CA) {
		t.Fatalf("kept %s, want the P-384 CA", left[0].Subject.CommonName)
	}
}

func mintCLIStrictCert(t *testing.T, pub, signer any, cn string, isCA bool, now time.Time, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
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

func writeCLIPEM(t *testing.T, path string, certs ...*x509.Certificate) {
	t.Helper()
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
