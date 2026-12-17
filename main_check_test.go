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
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// exitPending is the "changes pending" status of allowlist --check and
// create --check. The exit-code contract test (see docs/usage.md) should
// list it once that test is on master.
const exitPending = 3

func TestAllowlistCheckCLI(t *testing.T) {
	bin := cliBinary(t)
	src := readTestFile(t, filepath.Join("testdata", "lots.crt"))

	t.Run("pending exits 3 and writes nothing", func(t *testing.T) {
		home, bundle, before := certifiBundle(t, src)
		al := writeKeepFirstAllowlist(t, src)
		res := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", al, "--check")
		if res.code != exitPending {
			t.Fatalf("code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		if res.stderr != "" {
			t.Fatalf("stderr=%q, want empty", res.stderr)
		}
		if !strings.Contains(res.stdout, "no changes made") {
			t.Fatalf("stdout is not the dry-run plan:\n%s", res.stdout)
		}
		assertSameBytes(t, bundle, before)
		// --check needs no backup and takes none.
		assertNoBackupRoot(t, home)

		// Without --check the same run is refused for want of a backup.
		real := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", al)
		assertRuntimeError(t, real, "")
		assertSameBytes(t, bundle, before)
	})

	t.Run("same plan as dry-run, and wins over it", func(t *testing.T) {
		home, bundle, _ := certifiBundle(t, src)
		al := writeKeepFirstAllowlist(t, src)
		base := []string{"allowlist", "--app", "certifi", "--store", bundle, "--file", al}
		// --dry-run refuses without a backup; --check does not.
		if res := runCLI(t, bin, home, append(base, "--dry-run")...); res.code != 1 {
			t.Fatalf("dry-run without backup: code=%d stderr=%q", res.code, res.stderr)
		}
		withoutBackup := runCLI(t, bin, home, append(base, "--check")...)
		if res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle); res.code != 0 {
			t.Fatalf("backup code=%d stderr=%q", res.code, res.stderr)
		}
		dry := runCLI(t, bin, home, append(base, "--dry-run")...)
		if withoutBackup.code != exitPending || withoutBackup.stdout != dry.stdout {
			t.Fatalf("--check without backup: code=%d stdout=%q", withoutBackup.code, withoutBackup.stdout)
		}
		if dry.code != 0 {
			t.Fatalf("dry-run code=%d stderr=%q", dry.code, dry.stderr)
		}
		for _, extra := range [][]string{{"--check"}, {"--check", "--dry-run"}} {
			res := runCLI(t, bin, home, append(base, extra...)...)
			if res.code != exitPending {
				t.Fatalf("%v: code=%d stderr=%q", extra, res.code, res.stderr)
			}
			if res.stdout != dry.stdout {
				t.Fatalf("%v: plan differs from --dry-run\n--check:\n%s\n--dry-run:\n%s", extra, res.stdout, dry.stdout)
			}
		}
	})

	t.Run("count and json", func(t *testing.T) {
		home, bundle, _ := certifiBundle(t, src)
		al := writeKeepFirstAllowlist(t, src)
		base := []string{"allowlist", "--app", "certifi", "--store", bundle, "--file", al, "--check"}

		count := runCLI(t, bin, home, append(base, "--count")...)
		if count.code != exitPending {
			t.Fatalf("count code=%d stderr=%q", count.code, count.stderr)
		}
		n, err := strconv.Atoi(strings.TrimSpace(count.stdout))
		if err != nil || n < 1 {
			t.Fatalf("count stdout=%q", count.stdout)
		}

		countJSON := runCLI(t, bin, home, append(base, "--count", "--format", "json")...)
		var c struct {
			Count int `json:"count"`
		}
		if countJSON.code != exitPending || json.Unmarshal([]byte(countJSON.stdout), &c) != nil || c.Count != n {
			t.Fatalf("count json code=%d stdout=%q want count %d", countJSON.code, countJSON.stdout, n)
		}

		plan := runCLI(t, bin, home, append(base, "--format", "json")...)
		var p struct {
			DryRun  bool              `json:"dry_run"`
			Removed []json.RawMessage `json:"removed"`
		}
		if plan.code != exitPending || json.Unmarshal([]byte(plan.stdout), &p) != nil {
			t.Fatalf("plan json code=%d stdout=%q", plan.code, plan.stdout)
		}
		if !p.DryRun || len(p.Removed) != n {
			t.Fatalf("plan json dry_run=%v removed=%d, want true and %d", p.DryRun, len(p.Removed), n)
		}
	})

	t.Run("second run reports nothing pending", func(t *testing.T) {
		home, bundle, _ := certifiBundle(t, src)
		al := writeKeepFirstAllowlist(t, src)
		if res := runCLI(t, bin, home, "backup", "--app", "certifi", "--store", bundle); res.code != 0 {
			t.Fatalf("backup code=%d stderr=%q", res.code, res.stderr)
		}
		if res := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", al); res.code != 0 {
			t.Fatalf("allowlist code=%d stderr=%q", res.code, res.stderr)
		}
		after := readTestFile(t, bundle)

		res := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", al, "--check")
		if res.code != 0 {
			t.Fatalf("check after allowlist: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
		}
		count := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", al, "--check", "--count")
		if count.code != 0 || strings.TrimSpace(count.stdout) != "0" {
			t.Fatalf("count code=%d stdout=%q", count.code, count.stdout)
		}
		assertSameBytes(t, bundle, after)

		// An allowlist entry that matches nothing in the store is not pending.
		stale := writeTestFile(t, "stale.yaml", append(readTestFile(t, al), []byte("  - \""+strings.Repeat("ab", 32)+"\"\n")...))
		res = runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--file", stale, "--check")
		if res.code != 0 {
			t.Fatalf("stale entry counted as pending: code=%d stdout=%q", res.code, res.stdout)
		}
	})

	t.Run("missing store is a runtime error", func(t *testing.T) {
		home := t.TempDir()
		al := writeKeepFirstAllowlist(t, src)
		missing := filepath.Join(t.TempDir(), "nope", "cacert.pem")
		res := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", missing, "--file", al, "--check")
		assertRuntimeError(t, res, "store not found")
	})

	t.Run("usage errors stay 2", func(t *testing.T) {
		home, bundle, _ := certifiBundle(t, src)
		res := runCLI(t, bin, home, "allowlist", "--app", "certifi", "--store", bundle, "--check")
		if res.code != 2 {
			t.Fatalf("no --file: code=%d stderr=%q", res.code, res.stderr)
		}
	})

	t.Run("help", func(t *testing.T) {
		res := runCLI(t, bin, t.TempDir(), "allowlist", "--help")
		if res.code != 0 || !strings.Contains(res.stdout, "--check") || !strings.Contains(res.stdout, "exit 3") && !strings.Contains(res.stdout, "Exit 3") {
			t.Fatalf("allowlist help missing --check: code=%d\n%s", res.code, res.stdout)
		}
	})
}

func TestCreateCheckCLI(t *testing.T) {
	bin := cliBinary(t)
	src := readTestFile(t, filepath.Join("testdata", "lots.crt"))
	certs, err := certutil.Decode(src)
	if err != nil || len(certs) < 2 {
		t.Fatalf("lots.crt: len=%d err=%v", len(certs), err)
	}
	home, bundle, before := certifiBundle(t, src)
	al := writeKeepFirstAllowlist(t, src)
	out := filepath.Join(t.TempDir(), "kept.pem")
	base := []string{"create", "--app", "certifi", "--store", bundle, "--file", al, "--out", out}

	// Missing file: pending, and --check does not create it.
	res := runCLI(t, bin, home, append(base, "--check")...)
	if res.code != exitPending || res.stderr != "" || !strings.Contains(res.stdout, "does not exist") {
		t.Fatalf("missing: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("--check created %s: %v", out, err)
	}

	// Written file: up to date.
	if res := runCLI(t, bin, home, base...); res.code != 0 {
		t.Fatalf("create code=%d stderr=%q", res.code, res.stderr)
	}
	written := readTestFile(t, out)
	res = runCLI(t, bin, home, append(base, "--check")...)
	if res.code != 0 || !strings.Contains(res.stdout, "up to date") {
		t.Fatalf("up to date: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}

	// Same certificates in another order, with comments, still match.
	reordered := append([]byte("# generated elsewhere\n"), written...)
	if err := os.WriteFile(out, reordered, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCLI(t, bin, home, append(base, "--check")...); res.code != 0 {
		t.Fatalf("same set: code=%d stdout=%q", res.code, res.stdout)
	}

	// A different set: pending, file untouched.
	other := certs[len(certs)-1]
	if certutil.GetHexSHA256Fingerprint(*other) == certutil.GetHexSHA256Fingerprint(*firstAllowlistedCert(t, certs)) {
		other = certs[0]
	}
	if err := certutil.ToFile(out, append(mustParse(t, written), other)); err != nil {
		t.Fatal(err)
	}
	differs := readTestFile(t, out)
	res = runCLI(t, bin, home, append(base, "--check")...)
	if res.code != exitPending || !strings.Contains(res.stdout, "differs") {
		t.Fatalf("differs: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	assertSameBytes(t, out, differs)

	// A file with no certificates differs too.
	if err := os.WriteFile(out, []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := runCLI(t, bin, home, append(base, "--check")...); res.code != exitPending {
		t.Fatalf("garbage: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}

	// An --out that cannot be read is a runtime error, not "pending".
	dir := t.TempDir()
	res = runCLI(t, bin, home, "create", "--app", "certifi", "--store", bundle, "--file", al, "--out", dir, "--check")
	if res.code != 1 {
		t.Fatalf("directory out: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}

	// The store is only read.
	assertSameBytes(t, bundle, before)
	assertNoBackupRoot(t, home)
}

func TestCreateCheckCLI_UsageErrors(t *testing.T) {
	bin := cliBinary(t)
	src := readTestFile(t, filepath.Join("testdata", "lots.crt"))
	home, bundle, _ := certifiBundle(t, src)
	al := writeKeepFirstAllowlist(t, src)
	out := filepath.Join(t.TempDir(), "kept")
	for _, tc := range []struct {
		name string
		args []string
		msg  string
	}{
		{"jks", []string{"--format", "jks", "--out", out}, "--check supports only --format pem"},
		{"pkcs12", []string{"--format", "pkcs12", "--out", out}, "--check supports only --format pem"},
		{"mobileconfig", []string{"--format", "mobileconfig", "--out", out}, "--check supports only --format pem"},
		{"no out", nil, "--check requires --out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"create", "--app", "certifi", "--store", bundle, "--file", al, "--check"}, tc.args...)
			assertUsageError(t, runCLI(t, bin, home, args...), tc.msg)
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("usage error created %s: %v", out, err)
			}
		})
	}
}

func mustParse(t *testing.T, pem []byte) []*x509.Certificate {
	t.Helper()
	certs, err := certutil.ParsePEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	return certs
}

// allowlist --app openssl --bundle with a fresh HOME has no backup, and the
// openssl missing-backup hint is returned even though the bundle exists.
// --check does not need a backup, so it plans anyway; without --check the
// run is still refused. A missing bundle is still an error under --check.
func TestAllowlistCheckCLI_OpenSSLBundleWithoutBackup(t *testing.T) {
	bin := cliBinary(t)
	src := readTestFile(t, filepath.Join("testdata", "lots.crt"))
	home, bundle, before := certifiBundle(t, src)
	al := writeKeepFirstAllowlist(t, src)

	res := runCLI(t, bin, home, "allowlist", "--app", "openssl", "--bundle", bundle, "--file", al, "--check")
	if res.code != exitPending {
		t.Fatalf("check: code=%d stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "no changes made") {
		t.Fatalf("check stdout is not the dry-run plan:\n%s", res.stdout)
	}
	assertSameBytes(t, bundle, before)
	assertNoBackupRoot(t, home)

	real := runCLI(t, bin, home, "allowlist", "--app", "openssl", "--bundle", bundle, "--file", al)
	assertRuntimeError(t, real, "")
	assertSameBytes(t, bundle, before)

	missing := filepath.Join(t.TempDir(), "missing.pem")
	gone := runCLI(t, bin, home, "allowlist", "--app", "openssl", "--bundle", missing, "--file", al, "--check")
	if gone.code != 1 {
		t.Fatalf("missing bundle: code=%d stdout=%q stderr=%q", gone.code, gone.stdout, gone.stderr)
	}
}
