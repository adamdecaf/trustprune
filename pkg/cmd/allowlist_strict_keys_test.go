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
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

func TestAllowlistStrictKeysDropsRSA2048CAInTempStore(t *testing.T) {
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
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mustStrictCert(t, &rsa2048.PublicKey, rsa2048, "Temp RSA2048 CA", true, now, nil)
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072CA := mustStrictCert(t, &rsa3072.PublicKey, rsa3072, "Temp RSA3072 CA", true, now, nil)

	rsaFP := certutil.GetHexSHA256Fingerprint(*rsaCA)
	bigFP := certutil.GetHexSHA256Fingerprint(*rsa3072CA)

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	writeStrictPEM(t, bundle, rsaCA, rsa3072CA)
	if err := BackupForAppWithFile("certifi", bundle); err != nil {
		t.Fatal(err)
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := (allowlist.Allowlist{Fingerprints: []string{rsaFP, bigFP}}).ToFile(alPath); err != nil {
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
	if strings.Contains(plan.String(), "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("default dry-run treated RSA-2048 as blocked:\n%s", plan.String())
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
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{StrictKeys: true}, nil)
	})
	if stdout != "" {
		t.Fatalf("strict-keys dry-run wrote stdout %q", stdout)
	}
	planText := plan.String()
	if !strings.Contains(planText, "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("strict-keys dry-run missing blocked clause:\n%s", planText)
	}
	if !strings.Contains(planText, "dry-run: 1 kept, 1 removed") {
		t.Fatalf("strict-keys dry-run summary:\n%s", planText)
	}
	after, err = os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("strict-keys dry-run modified the bundle")
	}

	store.SetDryRun(false)
	store.SetDryRunOutput(nil)
	stdout = captureStdout(t, func() error {
		return AllowlistForAppWithStore("certifi", bundle, alPath, allowlist.FetchOptions{StrictKeys: true}, nil)
	})
	if !strings.Contains(stdout, "1 removed, 1 kept") || !strings.Contains(stdout, "allowlisted but blocked (rsa2048-ca=1)") {
		t.Fatalf("strict-keys apply stdout:\n%s", stdout)
	}
	left, err := store.CertifiStoreAt(bundle).List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 {
		t.Fatalf("store has %d certificates, want 1", len(left))
	}
	if certutil.HasRSA2048CAKey(left[0]) {
		t.Fatalf("store still has RSA-2048 CA %s", left[0].Subject.CommonName)
	}
}
