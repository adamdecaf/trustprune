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
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func TestAllowlistStrictDropsP256CAInTempStore(t *testing.T) {
	store.SetDryRun(false)
	store.SetDryRunVerbose(false)
	store.SetAllowlistCountOnly(false)
	store.SetForceRestore(false)
	store.SetDryRunOutput(nil)
	t.Cleanup(func() {
		store.SetDryRun(false)
		store.SetDryRunVerbose(false)
		store.SetAllowlistCountOnly(false)
		store.SetForceRestore(false)
		store.SetDryRunOutput(nil)
	})

	now := time.Now()
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mustStrictCert(t, &p256Key.PublicKey, p256Key, "Temp P256 CA", true, now, nil)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384CA := mustStrictCert(t, &p384Key.PublicKey, p384Key, "Temp P384 CA", true, now, nil)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mustStrictCert(t, &rsaKey.PublicKey, rsaKey, "Temp RSA CA", true, now, nil)

	p256FP := certutil.GetHexSHA256Fingerprint(*p256CA)
	p384FP := certutil.GetHexSHA256Fingerprint(*p384CA)
	rsaFP := certutil.GetHexSHA256Fingerprint(*rsaCA)

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	writeStrictPEM(t, bundle, p256CA, p384CA, rsaCA)
	if err := BackupForAppWithFile("certifi", bundle); err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := (allowlist.Allowlist{Fingerprints: []string{p256FP, p384FP, rsaFP}}).ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}

	store.SetDryRun(true)
	var plan bytes.Buffer
	store.SetDryRunOutput(&plan)
	stdout := captureStdout(t, func() error {
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{}, nil)
	})
	if stdout != "" {
		t.Fatalf("default dry-run wrote stdout %q", stdout)
	}
	if strings.Contains(plan.String(), "p256-ca") && strings.Contains(plan.String(), "allowlisted but blocked") {
		t.Fatalf("default dry-run treated P-256 as blocked:\n%s", plan.String())
	}
	after, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("default dry-run modified the bundle")
	}

	plan.Reset()
	stdout = captureStdout(t, func() error {
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{Strict: true}, nil)
	})
	if stdout != "" {
		t.Fatalf("strict dry-run wrote stdout %q", stdout)
	}
	planText := plan.String()
	if !strings.Contains(planText, "allowlisted but blocked (p256-ca=1)") {
		t.Fatalf("strict dry-run missing blocked clause:\n%s", planText)
	}
	if !strings.Contains(planText, "dry-run: 2 kept, 1 removed") {
		t.Fatalf("strict dry-run summary:\n%s", planText)
	}
	after, err = os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("strict dry-run modified the bundle")
	}

	store.SetDryRun(false)
	store.SetDryRunOutput(nil)
	stdout = captureStdout(t, func() error {
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{Strict: true}, nil)
	})
	if !strings.Contains(stdout, "1 removed, 2 kept") || !strings.Contains(stdout, "allowlisted but blocked (p256-ca=1)") {
		t.Fatalf("strict apply stdout:\n%s", stdout)
	}
	left, err := store.CertifiStoreAt(bundle).List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 2 {
		t.Fatalf("store has %d certificates, want 2", len(left))
	}
	for _, c := range left {
		if certutil.HasECDSAP256CAKey(c) {
			t.Fatalf("store still has P-256 CA %s", c.Subject.CommonName)
		}
	}
}

func writeStrictPEM(t *testing.T, path string, certs ...*x509.Certificate) {
	t.Helper()
	var buf bytes.Buffer
	for _, c := range certs {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
