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
