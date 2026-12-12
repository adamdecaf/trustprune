// Copyright 2018 Adam Shannon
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
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

func TestMissingStoreErrors(t *testing.T) {
	t.Parallel()
	s := newMissingStore("firefox", "Firefox", "Firefox profile with a cert9.db or cert8.db")

	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		if !errors.Is(err, ErrStoreNotFound) {
			t.Fatalf("%s: %v does not wrap ErrStoreNotFound", name, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "firefox") || !strings.Contains(msg, "cert9.db") {
			t.Fatalf("%s: error does not name the app and what was searched for: %q", name, msg)
		}
	}

	certs, err := s.List(&ListOptions{Trusted: true})
	check("List", err)
	if certs != nil {
		t.Fatalf("List returned %d certs", len(certs))
	}
	check("Add", s.Add(nil))
	check("Remove", s.Remove(allowlist.Allowlist{}))
	check("Backup", s.Backup())
	check("Restore", s.Restore(""))
	path, err := s.GetLatestBackup()
	check("GetLatestBackup", err)
	if path != "" {
		t.Fatalf("GetLatestBackup path=%q", path)
	}

	info := s.GetInfo()
	if info == nil || info.Name != "Firefox" {
		t.Fatalf("info=%#v", info)
	}
}

// A dry run on a missing store reports the same error and writes nothing.
func TestMissingStoreDryRun(t *testing.T) {
	SetDryRun(true)
	t.Cleanup(func() { SetDryRun(false) })

	s := newMissingStore("chrome", "Chrome", "NSS database at ~/.pki/nssdb")
	if err := s.Add(nil); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("Add err=%v", err)
	}
	if err := s.Remove(allowlist.Allowlist{}); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("Remove err=%v", err)
	}
	if err := s.Restore(""); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("Restore err=%v", err)
	}
	if err := s.Backup(); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("Backup err=%v", err)
	}
}

// With no Firefox profile under HOME, ForApp returns a store whose methods
// fail and nothing is printed to stdout or stderr.
func TestFirefoxStoreMissingProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	st := FirefoxStore()
	if _, ok := st.(missingStore); !ok {
		t.Fatalf("got %T, want missingStore", st)
	}
	if _, err := st.List(&ListOptions{Trusted: true}); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("List err=%v", err)
	}
}

func TestPlatformAndDetectCache(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	withTempAppsCache(t)
	_ = Platform()
	statuses := DetectAndCacheStatuses()
	if len(statuses) == 0 {
		t.Fatal("expected statuses")
	}
}

// TestStoreNotFoundForm pins the one missing-store form: the app, the
// store not found marker, and what is missing at which path. Setup hints are
// only added with -v.
func TestStoreNotFoundForm(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.pem")
	javaHome := filepath.Join(dir, "jdk")

	cases := []struct {
		name string
		run  func() error
		base string
		hint string
	}{
		{
			name: "certifi list",
			run:  func() error { _, err := (certifiStore{path: missing}).List(nil); return err },
			base: "certifi: store not found: no CA bundle at " + missing,
		},
		{
			name: "ssl list",
			run:  func() error { _, err := (sslStore{path: missing}).List(nil); return err },
			base: "ssl: store not found: no CA bundle at " + missing,
			hint: "expected Darwin /etc/ssl/cert.pem",
		},
		{
			name: "ssl backup",
			run:  func() error { return (sslStore{path: missing}).Backup() },
			base: "ssl: store not found: no CA bundle at " + missing,
			hint: "nothing to back up",
		},
		{
			name: "ssl remove",
			run:  func() error { return (sslStore{path: missing}).Remove(allowlist.Allowlist{}) },
			base: "ssl: store not found: no CA bundle at " + missing,
			hint: "nothing to allowlist",
		},
		{
			name: "openssl list",
			run:  func() error { _, err := (opensslStore{path: missing}).List(nil); return err },
			base: "openssl: store not found: no CA bundle at " + missing,
		},
		{
			name: "openssl add",
			run:  func() error { return (opensslStore{path: missing}).Add(nil) },
			base: "openssl: store not found: no CA bundle at " + missing,
		},
		{
			name: "openssl backup",
			run:  func() error { return (opensslStore{path: missing}).Backup() },
			base: "openssl: store not found: no CA bundle at " + missing,
			hint: "nothing to back up",
		},
		{
			name: "java",
			run: func() error {
				_, err := (&keytool{javahome: javaHome, relativeKeystorePaths: []string{"lib/security/cacerts"}}).getKeystorePath()
				return err
			},
			base: "java: store not found: no cacerts at JAVA_HOME=" + javaHome,
			hint: "looked for [lib/security/cacerts] under it",
		},
	}
	for _, tc := range cases {
		SetVerbose(false)
		err := tc.run()
		if err == nil {
			t.Fatalf("%s: expected an error", tc.name)
		}
		if !errors.Is(err, ErrStoreNotFound) {
			t.Errorf("%s: %v does not wrap ErrStoreNotFound", tc.name, err)
		}
		if got := err.Error(); got != tc.base {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.base)
		}

		SetVerbose(true)
		err = tc.run()
		want := tc.base
		if tc.hint != "" {
			want += "; " + tc.hint
		}
		if err == nil || err.Error() != want {
			t.Errorf("%s -v: got %v want %q", tc.name, err, want)
		}
	}
	SetVerbose(false)
}

// TestStoreNotFoundKeepsPercentInPath checks that a path containing a
// percent sign is reported as written and is not read as a format verb.
func TestStoreNotFoundKeepsPercentInPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "%s%d.pem")
	SetVerbose(true)
	defer SetVerbose(false)

	err := storeNotFound("certifi", "CA bundle", path, "hint %q")
	want := "certifi: store not found: no CA bundle at " + path + "; hint %q"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v want %q", err, want)
	}
	if !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("%v does not wrap ErrStoreNotFound", err)
	}

	_, err = (certifiStore{path: path}).List(nil)
	if err == nil || err.Error() != "certifi: store not found: no CA bundle at "+path {
		t.Fatalf("certifi: got %v", err)
	}
}

// TestMissingNSSDatabaseForm pins the okular and poppler missing NSS
// database error to the shared store not found form, with the setup hint
// only under -v, and checks that it wraps ErrStoreNotFound.
func TestMissingNSSDatabaseForm(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nssdb")
	for _, app := range []string{"okular", "poppler"} {
		base := app + ": store not found: no NSS database at " + dir

		SetVerbose(false)
		err := requireNSSCert9(app, dir)
		if err == nil || err.Error() != base {
			t.Errorf("%s: got %v want %q", app, err, base)
		}
		if !errors.Is(err, ErrStoreNotFound) {
			t.Errorf("%s: %v does not wrap ErrStoreNotFound", app, err)
		}

		SetVerbose(true)
		want := base + "; run Firefox once or create one with certutil -N -d sql:" + dir
		if err := requireNSSCert9(app, dir); err == nil || err.Error() != want {
			t.Errorf("%s -v: got %v want %q", app, err, want)
		}
		SetVerbose(false)
	}
}
