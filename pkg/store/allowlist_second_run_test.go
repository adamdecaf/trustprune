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

package store

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// plannedRemovals runs a dry-run Remove and returns how many certificates it
// plans to remove or untrust. allowlist --check exits 3 when this is not zero.
func plannedRemovals(t *testing.T, s Modifier, al allowlist.Allowlist) int {
	t.Helper()
	enableDryRunCaptureAny(t)
	ResetAllowlistStats()
	if err := s.Remove(al); err != nil {
		t.Fatalf("dry-run Remove: %v", err)
	}
	stats, ok := LastAllowlistStats()
	if !ok {
		t.Fatal("dry-run Remove recorded no stats")
	}
	SetDryRun(false)
	SetDryRunOutput(nil)
	return stats.Removed
}

// assertSecondRunPlansNothing checks the property allowlist --check relies
// on: after a real run, the same allowlist plans nothing.
func assertSecondRunPlansNothing(t *testing.T, s Modifier, al allowlist.Allowlist, wantFirst int, afterRun func()) {
	t.Helper()
	if got := plannedRemovals(t, s, al); got != wantFirst {
		t.Fatalf("first plan removes %d, want %d", got, wantFirst)
	}
	if err := s.Remove(al); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if afterRun != nil {
		afterRun()
	}
	if got := plannedRemovals(t, s, al); got != 0 {
		t.Fatalf("second plan removes %d, want 0", got)
	}
}

func TestAllowlistSecondRunPlansNothing_PEMBundles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	keep := loadStoreCert(t, "example.crt", 0)
	certs := []*x509.Certificate{keep, loadStoreCert(t, "localcert.pem", 0)}
	al := allowlist.FromCertificates([]*x509.Certificate{keep})

	t.Run("openssl bundle", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ca-bundle.pem")
		if err := certutil.ToFile(path, certs); err != nil {
			t.Fatal(err)
		}
		s, err := OpenSSLBundleAt(path)
		if err != nil {
			t.Fatal(err)
		}
		m, ok := s.(Modifier)
		if !ok {
			t.Fatalf("%T is not a Modifier", s)
		}
		assertSecondRunPlansNothing(t, m, al, 1, nil)
	})

	t.Run("certifi", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cacert.pem")
		if err := certutil.ToFile(path, certs); err != nil {
			t.Fatal(err)
		}
		s, err := ForAppWithStore("certifi", path)
		if err != nil {
			t.Fatal(err)
		}
		m, ok := s.(Modifier)
		if !ok {
			t.Fatalf("%T is not a Modifier", s)
		}
		assertSecondRunPlansNothing(t, m, al, 1, nil)
	})
}

func TestAllowlistSecondRunPlansNothing_FreeBSD(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backups live under a unix home")
	}
	e := newFreebsdEnv15(t)
	certs := freebsdTestCerts(t, 3)
	if err := e.store.Add(certs); err != nil {
		t.Fatal(err)
	}
	al := allowlist.FromCertificates(certs[:1])
	assertSecondRunPlansNothing(t, e.store, al, 2, nil)
}
