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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func TestCLIAllowlistStrictKeys(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	now := time.Now()

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mintCLIStrictCert(t, &rsa2048.PublicKey, rsa2048, "CLI RSA2048 CA", true, now, nil)
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072CA := mintCLIStrictCert(t, &rsa3072.PublicKey, rsa3072, "CLI RSA3072 CA", true, now, nil)

	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	writeCLIPEM(t, bundle, rsaCA, rsa3072CA)
	backup := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle)
	if backup.code != 0 {
		t.Fatalf("backup code=%d stdout=%s stderr=%s", backup.code, backup.stdout, backup.stderr)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	al := allowlist.FromCertificates([]*x509.Certificate{rsaCA, rsa3072CA})
	if err := al.ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	before := readTestFile(t, bundle)

	plain := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--dry-run")
	if plain.code != 0 {
		t.Fatalf("default dry-run code=%d stdout=%s stderr=%s", plain.code, plain.stdout, plain.stderr)
	}
	if strings.Contains(plain.stdout, "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("default dry-run dropped RSA-2048 CA:\n%s", plain.stdout)
	}
	if !strings.Contains(plain.stdout, "dry-run: 2 kept, 0 removed") {
		t.Fatalf("default dry-run summary:\n%s", plain.stdout)
	}
	assertSameBytes(t, bundle, before)

	strict := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--strict-keys", "--dry-run", "-v")
	if strict.code != 0 {
		t.Fatalf("strict-keys dry-run code=%d stdout=%s stderr=%s", strict.code, strict.stdout, strict.stderr)
	}
	if !strings.Contains(strict.stdout, "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("strict-keys dry-run missing blocked clause:\n%s", strict.stdout)
	}
	if !strings.Contains(strict.stdout, "dry-run: 1 kept, 1 removed") {
		t.Fatalf("strict-keys dry-run summary:\n%s", strict.stdout)
	}
	reason, ok := verbosePlanReason(strict.stdout, "remove", "CLI RSA2048 CA")
	if !ok {
		t.Fatalf("strict-keys verbose dry-run has no remove row for CLI RSA2048 CA:\n%s", strict.stdout)
	}
	if !strings.Contains(reason, "rsa2048-ca") {
		t.Fatalf("strict-keys verbose dry-run REASON cell for CLI RSA2048 CA = %q, want rsa2048-ca:\n%s", reason, strict.stdout)
	}
	assertSameBytes(t, bundle, before)

	named := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--drop-rsa2048-ca", "--dry-run")
	if named.code != 0 {
		t.Fatalf("drop-rsa2048-ca dry-run code=%d stdout=%s stderr=%s", named.code, named.stdout, named.stderr)
	}
	if !strings.Contains(named.stdout, "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("drop-rsa2048-ca dry-run missing blocked clause:\n%s", named.stdout)
	}
	if !strings.Contains(named.stdout, "dry-run: 1 kept, 1 removed") {
		t.Fatalf("drop-rsa2048-ca dry-run summary:\n%s", named.stdout)
	}
	assertSameBytes(t, bundle, before)

	apply := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", alPath, "--strict-keys")
	if apply.code != 0 {
		t.Fatalf("strict-keys apply code=%d stdout=%s stderr=%s", apply.code, apply.stdout, apply.stderr)
	}
	if !strings.Contains(apply.stdout, "1 removed, 1 kept") || !strings.Contains(apply.stdout, "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("strict-keys apply stdout:\n%s", apply.stdout)
	}
	left, err := store.CertifiStoreAt(bundle).List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 {
		t.Fatalf("store has %d certificates, want 1", len(left))
	}
	if certutil.HasRSA2048CAKey(left[0]) {
		t.Fatal("store still has the RSA-2048 CA")
	}
	if certutil.GetHexSHA256Fingerprint(*left[0]) != certutil.GetHexSHA256Fingerprint(*rsa3072CA) {
		t.Fatalf("kept %s, want the RSA-3072 CA", left[0].Subject.CommonName)
	}
}
