// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build darwin
// +build darwin

package store

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLatestBackupMatches_DarwinRequiresAdminTrustRecord checks that a
// matching darwin backup is reused only when it recorded the admin trust
// settings, as an export or as the absent marker. A pre-upgrade backup
// without either file is not reused. Only temp directories are used.
func TestLatestBackupMatches_DarwinRequiresAdminTrustRecord(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  bool
	}{
		{"recorded export", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, darwinAdminTrustBackupName), []byte(darwinAdminTrustFixture), 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"absent marker", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, darwinAdminTrustAbsentName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"pre-upgrade backup", func(*testing.T, string) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			parent := filepath.Join(home, "Library", "trustprune", darwinBackupDir)
			if err := os.MkdirAll(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			prev := darwinAdminTrustExport
			if tc.name == "absent marker" {
				darwinAdminTrustExport = stubAdminTrustAbsent()
			} else {
				darwinAdminTrustExport = stubAdminTrustExport(darwinAdminTrustFixture)
			}
			t.Cleanup(func() { darwinAdminTrustExport = prev })

			id := NewBackupIdentity("darwin", systemKeychain)
			dir := writeTestBackup(t, parent, "trustprune-backup-20261226T000000Z", id, time.Now().UTC())
			tc.setup(t, dir)

			latest, match, err := LatestBackupMatches(darwinStore{}, id, contentHash(id, nil))
			if err != nil {
				t.Fatal(err)
			}
			if match != tc.want {
				t.Fatalf("match=%v, want %v (latest %s)", match, tc.want, latest)
			}
		})
	}
}

// TestDarwinBackupRemovesEmptyDirOnAdminExportFailure checks that a failed
// admin trust export does not leave an empty timestamp directory behind,
// which would otherwise become the newest backup. The backup is staged in a
// hidden directory, so the failed export leaves neither a timestamp directory
// nor a staging directory. The export is stubbed, and
// the failure returns before the login keychain is read.
func TestDarwinBackupRemovesEmptyDirOnAdminExportFailure(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	prev := darwinAdminTrustExport
	darwinAdminTrustExport = func(string) ([]byte, error) {
		return []byte("security: authorization failed\n"), errors.New("exit status 1")
	}
	t.Cleanup(func() { darwinAdminTrustExport = prev })

	if err := (darwinStore{}).Backup(); err == nil {
		t.Fatal("expected backup to fail")
	}
	parent := filepath.Join(home, "Library", "trustprune", darwinBackupDir)
	ents, err := os.ReadDir(parent)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("failed backup left %d entries in %s", len(ents), parent)
	}
}

// TestDarwinBackupStagesUntilComplete checks that a darwin backup is written
// to a hidden staging directory and published under its timestamp name only
// after the admin trust settings and the login keychain exports are written.
// A failure while reading the login keychain leaves no timestamp directory
// and no staging directory, and the older backup stays the latest. A
// successful backup publishes a complete directory. The login keychain path
// is pointed at a temp directory, so the real login keychain is not read.
func TestDarwinBackupStagesUntilComplete(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	prevExport := darwinAdminTrustExport
	darwinAdminTrustExport = stubAdminTrustExport(darwinAdminTrustFixture)
	t.Cleanup(func() { darwinAdminTrustExport = prevExport })
	prevLogin := loginKeychain
	t.Cleanup(func() { loginKeychain = prevLogin })

	parent := filepath.Join(home, "Library", "trustprune", darwinBackupDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	older := filepath.Join(parent, "trustprune-backup-20200101T000000Z")
	if err := os.MkdirAll(filepath.Join(older, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}

	// The login keychain exists, so Backup reads it after writing the
	// admin trust settings. The read is stubbed to fail, because macOS
	// security find-certificate can exit 0 for a directory or a file that
	// is not a keychain.
	badLogin := filepath.Join(t.TempDir(), "login.keychain")
	if err := os.WriteFile(badLogin, []byte("not a keychain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loginKeychain = badLogin
	prevRead := darwinReadLoginCerts
	darwinReadLoginCerts = func(paths ...string) ([]*x509.Certificate, error) {
		return nil, errors.New("login keychain cannot be read")
	}
	t.Cleanup(func() { darwinReadLoginCerts = prevRead })
	if err := (darwinStore{}).Backup(); err == nil {
		t.Fatal("expected backup to fail when the login keychain cannot be read")
	}
	ents, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != filepath.Base(older) {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("failed backup left %v in %s, want only the older backup", names, parent)
	}
	latest, err := (darwinStore{}).GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if latest != older {
		t.Fatalf("latest backup after failure=%s, want %s", latest, older)
	}

	// A successful backup publishes the complete directory.
	loginKeychain = filepath.Join(t.TempDir(), "login.keychain")
	created, err := BackupWithPath(darwinStore{})
	if err != nil {
		t.Fatal(err)
	}
	if created == "" || filepath.Dir(created) != parent {
		t.Fatalf("created backup path=%q, want a timestamp directory in %s", created, parent)
	}
	if _, _, ok := parseBackupDirName(filepath.Base(created)); !ok {
		t.Fatalf("created backup %s is not a timestamp directory", created)
	}
	for _, name := range []string{darwinAdminTrustBackupName, "login.keychain"} {
		if _, err := os.Lstat(filepath.Join(created, name)); err != nil {
			t.Fatalf("published backup missing %s: %v", name, err)
		}
	}
	ents, err = os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("staging directory %s left after successful backup", e.Name())
		}
	}
	latest, err = (darwinStore{}).GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if latest != created {
		t.Fatalf("latest backup after success=%s, want %s", latest, created)
	}
}

// TestDarwinBackupMissingLoginKeychainIsRestorable checks that a backup taken
// while the login keychain is missing still holds an empty login.keychain/
// directory next to the admin trust settings, so restore accepts it.
func TestDarwinBackupMissingLoginKeychainIsRestorable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	prevExport := darwinAdminTrustExport
	darwinAdminTrustExport = stubAdminTrustAbsent()
	t.Cleanup(func() { darwinAdminTrustExport = prevExport })
	prevLogin := loginKeychain
	loginKeychain = filepath.Join(t.TempDir(), "login.keychain")
	t.Cleanup(func() { loginKeychain = prevLogin })

	created, err := BackupWithPath(darwinStore{})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(created, "login.keychain"))
	if err != nil || !st.IsDir() {
		t.Fatalf("backup taken without a login keychain has no login.keychain/ directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(created, darwinAdminTrustAbsentName)); err != nil {
		t.Fatalf("backup missing absent admin trust marker: %v", err)
	}
	got, err := resolveDarwinLoginBackupDir(created)
	if err != nil {
		t.Fatalf("restore rejected backup taken without a login keychain: %v", err)
	}
	if want := resolvedDarwinTestPath(t, filepath.Join(created, "login.keychain")); got != want {
		t.Fatalf("resolved login backup=%s, want %s", got, want)
	}
}
