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
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestCLI_AllowlistVerifyHosts(t *testing.T) {
	bin := cliBinary(t)
	home := t.TempDir()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	root := srv.Certificate()

	src, err := os.ReadFile(filepath.Join("testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "cacert.pem")
	withRoot := append(append([]byte(nil), src...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	if err := os.WriteFile(bundle, withRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.FromFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, c := range certs {
		if !bytes.Equal(c.Raw, root.Raw) {
			keep = append(keep, certutil.GetHexSHA256Fingerprint(*c))
		}
	}
	alPath := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := (allowlist.Allowlist{Fingerprints: keep}).ToFile(alPath); err != nil {
		t.Fatal(err)
	}
	host := srv.Listener.Addr().String()
	base := []string{"allowlist", "--app", "certifi", "--store", bundle, "--file", alPath}

	// Usage errors, exit 2, before any change.
	res := runCLI(t, bin, home, append(base, "--verify-hosts", host)...)
	assertUsageError(t, res, "require --backup")
	res = runCLI(t, bin, home, append(base, "--backup", "--verify-hosts", "bad host")...)
	assertUsageError(t, res, "invalid host")
	res = runCLI(t, bin, home, append(base, "--backup", "--verify-file", filepath.Join(home, "missing.txt"))...)
	assertUsageError(t, res, "--verify-file")
	for _, app := range []string{"firefox", "poppler"} {
		res = runCLI(t, bin, home, "allowlist", "--app", app, "--file", alPath, "--backup", "--verify-hosts", host)
		assertUsageError(t, res, "v1 supports")
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		res = runCLI(t, bin, home, "allowlist", "--file", alPath, "--backup", "--verify-hosts", host)
		assertUsageError(t, res, "v1 supports")
	}
	if got, _ := os.ReadFile(bundle); !bytes.Equal(got, withRoot) { //nolint:gosec // a temp test bundle
		t.Fatal("a usage error changed the store")
	}

	// Dry run: reports, dials nothing, changes nothing.
	res = runCLI(t, bin, home, append(base, "--backup", "--verify-hosts", host, "--dry-run")...)
	if res.code != 0 || !strings.Contains(res.stdout, "dry-run: would verify 1 hosts") {
		t.Fatalf("dry-run: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}

	// Real run: the removed root breaks the host, so exit 4 and rollback.
	res = runCLI(t, bin, home, append(base, "--backup", "--verify-hosts", host, "--non-interactive")...)
	if res.code != 4 {
		t.Fatalf("rollback: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "verification failed for 1 host(s)") || !strings.Contains(res.stderr, "Rolled back to ") {
		t.Fatalf("rollback stderr %q", res.stderr)
	}
	if got, _ := os.ReadFile(bundle); !bytes.Equal(got, withRoot) { //nolint:gosec // a temp test bundle
		t.Fatal("store is not byte-identical after rollback")
	}
}
