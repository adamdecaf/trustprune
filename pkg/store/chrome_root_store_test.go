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
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestChromeRootStore__snapshotMatchesGeneratedFingerprints(t *testing.T) {
	certs, err := chromeRootCerts()
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) == 0 || len(certs) != len(chromeRootStoreSHA256) {
		t.Fatalf("got %d certificates, %d fingerprints", len(certs), len(chromeRootStoreSHA256))
	}
	seen := make(map[string]bool)
	for i, c := range certs {
		fp := certutil.GetHexSHA256Fingerprint(*c)
		if fp != chromeRootStoreSHA256[i] {
			t.Errorf("cert %d (%s) has SHA-256 %s, root_store.textproto says %s", i, c.Subject.CommonName, fp, chromeRootStoreSHA256[i])
		}
		if seen[fp] {
			t.Errorf("duplicate root %s", fp)
		}
		seen[fp] = true
	}
	if chromeRootStoreVersion <= 0 {
		t.Errorf("version %d", chromeRootStoreVersion)
	}
	if !strings.HasPrefix(chromeRootStoreSource, "chromium/src ") {
		t.Errorf("source %q", chromeRootStoreSource)
	}
}

// The roots are real: every one is a self-signed CA certificate that
// verifies its own signature.
func TestChromeRootStore__rootsAreSelfSignedCAs(t *testing.T) {
	certs, err := chromeRootCerts()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range certs {
		if !c.IsCA {
			t.Errorf("%s is not a CA", c.Subject)
		}
		if c.Subject.String() != c.Issuer.String() {
			t.Errorf("%s is not self-signed (issuer %s)", c.Subject, c.Issuer)
		}
		if c.SignatureAlgorithm == x509.SHA1WithRSA {
			// crypto/x509 refuses SHA-1 signatures. Chrome still lists a few
			// old roots that use one, so the signature can't be checked here.
			continue
		}
		if err := c.CheckSignatureFrom(c); err != nil {
			t.Errorf("%s does not verify its own signature: %v", c.Subject, err)
		}
	}
}

// Fingerprints published by the CAs themselves. The snapshot must hold them,
// under the same subject name.
func TestChromeRootStore__wellKnownRoots(t *testing.T) {
	want := map[string]string{
		"ISRG Root X1":                                  "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
		"DigiCert Global Root G2":                       "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
		"Amazon Root CA 1":                              "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
		"GlobalSign Root CA - R3":                       "cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b",
		"Microsoft RSA Root Certificate Authority 2017": "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
	}
	certs, err := chromeRootCerts()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, c := range certs {
		name := c.Subject.CommonName
		if name == "GlobalSign" && len(c.Subject.OrganizationalUnit) > 0 {
			name = c.Subject.OrganizationalUnit[0] // GlobalSign names its roots by OU
		}
		got[name] = certutil.GetHexSHA256Fingerprint(*c)
	}
	for name, fp := range want {
		if got[name] != fp {
			t.Errorf("%s: snapshot has %q, want %s", name, got[name], fp)
		}
	}
}

// The Mozilla baseline is generated from a different source. Chrome and
// Mozilla publish nearly the same set of public TLS roots, so most of
// Chrome's roots must be in it.
func TestChromeRootStore__overlapsMozillaBaseline(t *testing.T) {
	bs, err := os.ReadFile(filepath.Join("..", "..", "docs", "downloads", "allowlists", "mozilla-included.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	mozilla := make(map[string]bool)
	for _, m := range regexp.MustCompile(`"([0-9a-f]{64})"`).FindAllStringSubmatch(string(bs), -1) {
		mozilla[m[1]] = true
	}
	shared := 0
	for _, fp := range chromeRootStoreSHA256 {
		if mozilla[fp] {
			shared++
		}
	}
	if min := len(chromeRootStoreSHA256) * 8 / 10; shared < min {
		t.Fatalf("only %d of %d Chrome roots are in the Mozilla baseline (%d), want at least %d", shared, len(chromeRootStoreSHA256), len(mozilla), min)
	}
}

func TestChromeRootStore__list(t *testing.T) {
	s := chromeRootStore{}
	all, err := s.List(&ListOptions{Trusted: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != len(chromeRootStoreSHA256) {
		t.Fatalf("got %d, want %d", len(all), len(chromeRootStoreSHA256))
	}
	if nilOpts, err := s.List(nil); err != nil || len(nilOpts) != len(all) {
		t.Fatalf("nil options: %d certs, err=%v", len(nilOpts), err)
	}
	if none, err := s.List(&ListOptions{Untrusted: true}); err != nil || len(none) != 0 {
		t.Fatalf("untrusted only: %d certs, err=%v", len(none), err)
	}

	// The caller owns the certificates: editing one does not change what
	// the next call returns.
	want := all[0].Subject.CommonName
	all[0].Subject.CommonName = "edited"
	all[0].Raw[0] ^= 0xff
	again, _ := s.List(&ListOptions{Trusted: true})
	if again[0].Subject.CommonName != want || again[0].Raw[0] == all[0].Raw[0] {
		t.Fatal("List shares certificates between calls")
	}
}

func TestChromeRootStore__readOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	s := chromeRootStore{}
	checks := map[string]error{
		"Add":     s.Add(nil),
		"Remove":  s.Remove(allowlist.Allowlist{}),
		"Backup":  s.Backup(),
		"Restore": s.Restore(""),
	}
	for name, err := range checks {
		if !errors.Is(err, ErrChromeRootStoreReadOnly) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	where, err := s.GetLatestBackup()
	if where != "" || !errors.Is(err, ErrChromeRootStoreReadOnly) || !errors.Is(err, ErrNoBackupFound) {
		t.Errorf("GetLatestBackup: %q, %v", where, err)
	}
	hint := "run trustprune without --app chrome"
	if runtime.GOOS == "windows" {
		hint = "Windows platform store does not support"
	}
	if err := chromeReadOnlyError(); !strings.Contains(err.Error(), hint) || !errors.Is(err, ErrChromeRootStoreReadOnly) {
		t.Errorf("error %q does not say what to do instead (%q)", err, hint)
	}
}

func TestChromeRootStore__info(t *testing.T) {
	info := chromeRootStore{}.GetInfo()
	if info.Name != "Chrome" || !strings.Contains(info.Version, "Root Store v") || !strings.Contains(info.Path, chromeRootStoreSource) {
		t.Fatalf("info %#v", info)
	}
}

func TestChromeRootStore__status(t *testing.T) {
	st := chromeRootStoreStatus()
	if st.Name != "chrome" || !st.Found || !st.ReadOnly || st.GuideOnly {
		t.Fatalf("status %#v", st)
	}
	if st.StatusLabel() != "list only" {
		t.Fatalf("label %q", st.StatusLabel())
	}
	if !strings.Contains(st.Path, "Chrome Root Store v") {
		t.Fatalf("path %q", st.Path)
	}
}

// On macOS and Windows --app chrome is the Chrome Root Store, not the OS
// store. Linux keeps its NSS database.
func TestChromeStore__rootStoreOnDarwinAndWindows(t *testing.T) {
	_, isRootStore := ChromeStore().(chromeRootStore)
	want := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	if isRootStore != want {
		t.Fatalf("ChromeStore is root store = %v on %s, want %v", isRootStore, runtime.GOOS, want)
	}
	if want {
		if st := detectChrome(); st != chromeRootStoreStatus() {
			t.Fatalf("detectChrome = %#v", st)
		}
	}
}

func TestReadOnlyApp(t *testing.T) {
	want := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	for _, app := range []string{"chrome", " Chrome "} {
		if got := ReadOnlyApp(app); got != want {
			t.Errorf("ReadOnlyApp(%q) = %v on %s, want %v", app, got, runtime.GOOS, want)
		}
	}
	for _, app := range []string{"", "firefox", "java", runtime.GOOS} {
		if ReadOnlyApp(app) {
			t.Errorf("ReadOnlyApp(%q) = true", app)
		}
	}
}
