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
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"

	"github.com/adamdecaf/trustprune/pkg/certutil"
	"runtime"
	"strings"
	"testing"
)

// stubDarwinRestore replaces the admin trust import, the legacy admin trust
// reset, and the login keychain restore with recorders, so Restore tests
// never read or change a live keychain.
type stubDarwinRestore struct {
	imports   recordingAdminTrustImport
	legacy    int
	loginDirs []string
}

func stubDarwinRestoreCalls(t *testing.T) *stubDarwinRestore {
	t.Helper()
	st := &stubDarwinRestore{}
	origImport, origLegacy, origLogin := darwinAdminTrustImport, darwinRestoreLegacyAdminTrust, darwinRestoreLoginKeychain
	darwinAdminTrustImport = st.imports.run
	darwinRestoreLegacyAdminTrust = func() error { st.legacy++; return nil }
	darwinRestoreLoginKeychain = func(dir string, _ []darwinLoginExport) error { st.loginDirs = append(st.loginDirs, dir); return nil }
	t.Cleanup(func() {
		darwinAdminTrustImport, darwinRestoreLegacyAdminTrust, darwinRestoreLoginKeychain = origImport, origLegacy, origLogin
	})
	return st
}

func setDarwinHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

func TestDarwinRestore_AdminTrustStates(t *testing.T) {
	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T, ts string)
		wantImports int
		wantLegacy  int
	}{
		{"recorded", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
		}, 1, 0},
		{"absent", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		}, 1, 0},
		{"legacy", func(t *testing.T, ts string) {}, 0, 1},
	} {
		for _, dry := range []bool{false, true} {
			name := tc.name
			if dry {
				name += " dry-run"
			}
			t.Run(name, func(t *testing.T) {
				setDarwinHome(t)
				st := stubDarwinRestoreCalls(t)
				ts := darwinRestoreFixtureBackup(t)
				tc.setup(t, ts)
				var buf bytes.Buffer
				if dry {
					SetDryRunOutput(&buf)
					SetDryRun(true)
					t.Cleanup(func() {
						SetDryRun(false)
						SetDryRunOutput(nil)
					})
				}
				// Restore from the login.keychain directory, which must
				// still find the record in its parent.
				if err := (darwinStore{}).Restore(filepath.Join(ts, "login.keychain")); err != nil {
					t.Fatal(err)
				}
				out := buf.String()
				if dry {
					if len(st.imports.paths) != 0 || st.legacy != 0 || len(st.loginDirs) != 0 {
						t.Fatalf("dry-run changed state: imports=%v legacy=%d login=%v", st.imports.paths, st.legacy, st.loginDirs)
					}
					if !strings.Contains(out, filepath.Join(ts, "login.keychain")) {
						t.Fatalf("dry-run output %q does not name the login keychain backup", out)
					}
					switch tc.name {
					case "recorded":
						if !strings.Contains(out, filepath.Join(ts, darwinAdminTrustBackupName)) {
							t.Fatalf("dry-run output %q does not name the recorded export", out)
						}
					case "absent":
						if !strings.Contains(out, "clear admin trust settings") {
							t.Fatalf("dry-run output %q does not plan clearing admin trust settings", out)
						}
					case "legacy":
						if !strings.Contains(out, "no admin trust settings recorded") || !strings.Contains(out, "reset trust settings toward Apple system roots") {
							t.Fatalf("dry-run output %q does not describe the legacy behavior", out)
						}
					}
					return
				}
				if len(st.imports.paths) != tc.wantImports || st.legacy != tc.wantLegacy {
					t.Fatalf("imports=%v legacy=%d, want %d imports and legacy=%d", st.imports.paths, st.legacy, tc.wantImports, tc.wantLegacy)
				}
				if len(st.loginDirs) != 1 || st.loginDirs[0] != darwinRestoreRealPath(t, filepath.Join(ts, "login.keychain")) {
					t.Fatalf("login restore dirs=%v", st.loginDirs)
				}
				switch tc.name {
				case "recorded":
					if st.imports.contents[0] != darwinAdminTrustFixture {
						t.Fatalf("imported %q, want the recorded export", st.imports.contents[0])
					}
				case "absent":
					if st.imports.contents[0] != darwinEmptyAdminTrustSettings {
						t.Fatalf("imported %q, want the empty record", st.imports.contents[0])
					}
				}
			})
		}
	}
}

func TestDarwinRestore_BadAdminTrustRecordFailsBeforeWrites(t *testing.T) {
	for _, setup := range []func(t *testing.T, ts string){
		func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		},
		func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), "")
		},
		func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), "garbage")
		},
	} {
		for _, dry := range []bool{false, true} {
			setDarwinHome(t)
			st := stubDarwinRestoreCalls(t)
			ts := darwinRestoreFixtureBackup(t)
			setup(t, ts)
			if dry {
				SetDryRun(true)
				SetDryRunOutput(&bytes.Buffer{})
			}
			err := (darwinStore{}).Restore(ts)
			SetDryRun(false)
			SetDryRunOutput(nil)
			if err == nil {
				t.Fatalf("dry=%v: expected an error", dry)
			}
			if len(st.imports.paths) != 0 || st.legacy != 0 || len(st.loginDirs) != 0 {
				t.Fatalf("dry=%v: restore wrote after a bad record: imports=%v legacy=%d login=%v", dry, st.imports.paths, st.legacy, st.loginDirs)
			}
		}
	}
}

func TestDarwinRestore_ImportFailureStopsBeforeLoginKeychain(t *testing.T) {
	setDarwinHome(t)
	st := stubDarwinRestoreCalls(t)
	st.imports.err = errors.New("exit status 1")
	ts := darwinRestoreFixtureBackup(t)
	writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	if err := (darwinStore{}).Restore(ts); err == nil {
		t.Fatal("expected the import failure to be returned")
	}
	if len(st.loginDirs) != 0 {
		t.Fatalf("login keychain restored after a failed import: %v", st.loginDirs)
	}
}

func TestDarwinRestore_NoBackupFailsBeforeWrites(t *testing.T) {
	for _, dry := range []bool{false, true} {
		home := setDarwinHome(t)
		st := stubDarwinRestoreCalls(t)
		var buf bytes.Buffer
		if dry {
			SetDryRun(true)
			SetDryRunOutput(&buf)
		}
		err := (darwinStore{}).Restore("")
		SetDryRun(false)
		SetDryRunOutput(nil)
		if err == nil || !strings.Contains(err.Error(), "no backup for darwin") {
			t.Fatalf("dry=%v: err=%v, want no backup error", dry, err)
		}
		if len(st.imports.paths) != 0 || st.legacy != 0 || len(st.loginDirs) != 0 {
			t.Fatalf("dry=%v: restore wrote with no backup", dry)
		}
		if buf.Len() != 0 {
			t.Fatalf("dry-run printed a plan with no backup: %q", buf.String())
		}
		if _, err := os.Lstat(filepath.Join(home, "Library", "trustprune")); !os.IsNotExist(err) {
			t.Fatalf("dry=%v: backup directory created with no backup: %v", dry, err)
		}
	}
}

// TestDarwinRestore_TimestampDirSymlinkThenDotDot checks that restoring from
// a timestamp directory path with a symlink followed by "..", such as
// <root>/alias/.. where alias points to <root>/real/inner, selects the
// backup in <root>/real for both the login keychain certificates and the
// admin trust settings, not the backup in <root>.
func TestDarwinRestore_TimestampDirSymlinkThenDotDot(t *testing.T) {
	setDarwinHome(t)
	st := stubDarwinRestoreCalls(t)
	root := t.TempDir()
	real := filepath.Join(root, "real")
	for _, dir := range []string{filepath.Join(real, "inner"), filepath.Join(real, "login.keychain"), filepath.Join(root, "login.keychain")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeDarwinRestoreFixture(t, filepath.Join(real, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	writeDarwinRestoreFixture(t, filepath.Join(root, darwinAdminTrustAbsentName), "")
	if err := os.Symlink(filepath.Join("real", "inner"), filepath.Join(root, "alias")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a symlink on Windows: %v", err)
		}
		t.Fatal(err)
	}

	for _, where := range []string{root + "/alias/..", root + "/alias/../login.keychain"} {
		st.imports = recordingAdminTrustImport{}
		st.loginDirs = nil
		if err := (darwinStore{}).Restore(where); err != nil {
			t.Fatalf("%s: %v", where, err)
		}
		if len(st.loginDirs) != 1 || darwinRestoreRealPath(t, st.loginDirs[0]) != darwinRestoreRealPath(t, filepath.Join(real, "login.keychain")) {
			t.Fatalf("%s: login restore dirs=%v, want %s", where, st.loginDirs, filepath.Join(real, "login.keychain"))
		}
		if len(st.imports.contents) != 1 || st.imports.contents[0] != darwinAdminTrustFixture || st.legacy != 0 {
			t.Fatalf("%s: imported %q legacy=%d, want the recorded export from %s", where, st.imports.contents, st.legacy, real)
		}
	}
}

// TestDarwinRestore_DryRunCreatesNoTempFiles checks that a dry-run restore of
// a backup with recorded or absent admin trust settings creates no temporary
// files and writes nothing.
func TestDarwinRestore_DryRunCreatesNoTempFiles(t *testing.T) {
	for _, setup := range []func(t *testing.T, ts string){
		func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
		},
		func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		},
	} {
		setDarwinHome(t)
		st := stubDarwinRestoreCalls(t)
		ts := darwinRestoreFixtureBackup(t)
		setup(t, ts)
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		var buf bytes.Buffer
		SetDryRunOutput(&buf)
		SetDryRun(true)
		t.Cleanup(func() {
			SetDryRun(false)
			SetDryRunOutput(nil)
		})
		if err := (darwinStore{}).Restore(ts); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("dry-run created %d entries in the temp directory", len(entries))
		}
		if len(st.imports.paths) != 0 || st.legacy != 0 || len(st.loginDirs) != 0 {
			t.Fatalf("dry-run changed state: imports=%v legacy=%d login=%v", st.imports.paths, st.legacy, st.loginDirs)
		}
	}
}

// TestDarwinRestore_TimestampDirSymlinkThenDotDotWithSymlinkedChild checks
// that restoring from <root>/alias/.., where alias points to
// <root>/real/inner, uses the backup in <root>/real even when
// <root>/login.keychain is a symlink to <root>/real/login.keychain. The
// lexically cleaned <root>/login.keychain then names the same directory as
// the resolved child, but its parent <root> holds a different admin trust
// record (an absent marker) than <root>/real (a recorded export).
func TestDarwinRestore_TimestampDirSymlinkThenDotDotWithSymlinkedChild(t *testing.T) {
	setDarwinHome(t)
	st := stubDarwinRestoreCalls(t)
	root := t.TempDir()
	real := filepath.Join(root, "real")
	for _, dir := range []string{filepath.Join(real, "inner"), filepath.Join(real, "login.keychain")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeDarwinRestoreFixture(t, filepath.Join(real, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	writeDarwinRestoreFixture(t, filepath.Join(root, darwinAdminTrustAbsentName), "")
	for _, link := range []struct{ target, name string }{
		{filepath.Join("real", "inner"), filepath.Join(root, "alias")},
		{filepath.Join("real", "login.keychain"), filepath.Join(root, "login.keychain")},
	} {
		if err := os.Symlink(link.target, link.name); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("cannot create a symlink on Windows: %v", err)
			}
			t.Fatal(err)
		}
	}

	where := root + "/alias/.."
	got, err := resolveDarwinLoginBackupDir(where)
	if err != nil {
		t.Fatal(err)
	}
	if want := darwinRestoreRealPath(t, filepath.Join(real, "login.keychain")); got != want {
		t.Fatalf("resolveDarwinLoginBackupDir(%s) = %s, want %s", where, got, want)
	}
	if err := (darwinStore{}).Restore(where); err != nil {
		t.Fatal(err)
	}
	if len(st.loginDirs) != 1 || darwinRestoreRealPath(t, st.loginDirs[0]) != darwinRestoreRealPath(t, filepath.Join(real, "login.keychain")) {
		t.Fatalf("login restore dirs=%v, want %s", st.loginDirs, filepath.Join(real, "login.keychain"))
	}
	if len(st.imports.contents) != 1 || st.imports.contents[0] != darwinAdminTrustFixture || st.legacy != 0 {
		t.Fatalf("imported %q legacy=%d, want the recorded export from %s", st.imports.contents, st.legacy, real)
	}
}

// TestDarwinRestore_LoginExportsUsePreflightSnapshot checks that the login
// keychain phase restores the login keychain exports read during preflight,
// even when an export is removed or another is added after preflight, while
// the admin trust settings are being restored.
func TestDarwinRestore_LoginExportsUsePreflightSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, login string)
	}{
		{"export removed after preflight", func(t *testing.T, login string) {
			ents, err := os.ReadDir(login)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range ents {
				if err := os.Remove(filepath.Join(login, e.Name())); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"export added after preflight", func(t *testing.T, login string) {
			writeDarwinBackupCert(t, login)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setDarwinHome(t)
			ts := darwinRestoreFixtureBackup(t)
			login := filepath.Join(ts, "login.keychain")
			kept := writeDarwinBackupCert(t, login)
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)

			origImport, origLegacy, origLogin := darwinAdminTrustImport, darwinRestoreLegacyAdminTrust, darwinRestoreLoginKeychain
			origRead, origAdd := darwinReadLoginCerts, darwinAddTrustedCert
			t.Cleanup(func() {
				darwinAdminTrustImport, darwinRestoreLegacyAdminTrust, darwinRestoreLoginKeychain = origImport, origLegacy, origLogin
				darwinReadLoginCerts, darwinAddTrustedCert = origRead, origAdd
			})
			darwinRestoreLoginKeychain = restoreDarwinLoginKeychainCerts
			darwinRestoreLegacyAdminTrust = func() error { return nil }
			darwinAdminTrustImport = func(string) ([]byte, error) {
				tc.mutate(t, login)
				return nil, nil
			}
			darwinReadLoginCerts = func(...string) ([]*x509.Certificate, error) { return nil, nil }
			var added []string
			darwinAddTrustedCert = func(_, _, certPath string) ([]byte, error) {
				certs, err := certutil.FromFile(certPath)
				if err != nil {
					return nil, err
				}
				for _, c := range certs {
					added = append(added, certutil.GetHexSHA256Fingerprint(*c))
				}
				return nil, nil
			}

			if err := (darwinStore{}).Restore(ts); err != nil {
				t.Fatal(err)
			}
			if len(added) != 1 || added[0] != kept {
				t.Fatalf("added %v, want only the export %s read during preflight", added, kept)
			}
		})
	}
}

// TestDarwinRestore_ParentAliasRetargetedDuringPreflight checks that the
// login keychain exports and the admin trust settings record come from the
// same backup when the restore path is <alias>/login.keychain and alias is
// retargeted from backup A to backup B after the login exports are read and
// before the admin trust record is planned.
func TestDarwinRestore_ParentAliasRetargetedDuringPreflight(t *testing.T) {
	setDarwinHome(t)
	root := t.TempDir()
	a := filepath.Join(root, "a", "trustprune-backup-20261226T000000Z")
	b := filepath.Join(root, "b", "trustprune-backup-20261225T000000Z")
	for _, ts := range []string{a, b} {
		if err := os.MkdirAll(filepath.Join(ts, "login.keychain"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	certA := writeDarwinBackupCert(t, filepath.Join(a, "login.keychain"))
	writeDarwinBackupCert(t, filepath.Join(b, "login.keychain"))
	writeDarwinRestoreFixture(t, filepath.Join(a, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	writeDarwinRestoreFixture(t, filepath.Join(b, darwinAdminTrustAbsentName), "")
	alias := filepath.Join(root, "alias")
	darwinRestoreSymlink(t, filepath.Dir(a), alias)

	where := filepath.Join(alias, filepath.Base(a), "login.keychain")
	loginBackup, exports, _, err := resolveDarwinLoginBackup(where)
	if err != nil {
		t.Fatal(err)
	}
	if len(exports) != 1 || strings.TrimSuffix(exports[0].name, ".crt") != certA {
		t.Fatalf("exports=%v, want the export from backup A", exports)
	}

	// Retarget the alias to backup B before admin trust planning.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	darwinRestoreSymlink(t, filepath.Dir(b), alias)

	plan, err := planDarwinAdminTrustRestore(where, loginBackup, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.state != darwinAdminTrustRecorded || string(plan.data) != darwinAdminTrustFixture {
		t.Fatalf("state=%d, want the recorded export from backup A", plan.state)
	}
}

// TestPlanDarwinAdminTrustRestore_FlatDirAliasRetargeted checks that a flat
// backup directory selected through a symlink alias uses the admin trust
// record from the pinned directory, even if the alias is retargeted to
// another flat backup after the login exports are read.
func TestPlanDarwinAdminTrustRestore_FlatDirAliasRetargeted(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "flat-a")
	b := filepath.Join(root, "flat-b")
	for _, dir := range []string{a, b} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		writeDarwinBackupCert(t, dir)
	}
	writeDarwinRestoreFixture(t, filepath.Join(a, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	writeDarwinRestoreFixture(t, filepath.Join(b, darwinAdminTrustAbsentName), "")
	alias := filepath.Join(root, "alias")
	darwinRestoreSymlink(t, a, alias)

	loginBackup, exports, _, err := resolveDarwinLoginBackup(alias)
	if err != nil {
		t.Fatal(err)
	}
	if len(exports) != 1 || loginBackup != darwinRestoreRealPath(t, a) {
		t.Fatalf("loginBackup=%s exports=%d, want %s with one export", loginBackup, len(exports), a)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	darwinRestoreSymlink(t, b, alias)

	plan, err := planDarwinAdminTrustRestore(alias, loginBackup, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.state != darwinAdminTrustRecorded || string(plan.data) != darwinAdminTrustFixture {
		t.Fatalf("state=%d, want the recorded export from %s", plan.state, a)
	}
}

// TestPlanDarwinAdminTrustRestore_MissingBackupDirFails checks that admin
// trust planning fails, rather than treating the backup as legacy, when the
// backup directory disappears after the login exports are read.
func TestPlanDarwinAdminTrustRestore_MissingBackupDirFails(t *testing.T) {
	ts := darwinRestoreFixtureBackup(t)
	writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	loginBackup, _, _, err := resolveDarwinLoginBackup(ts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(ts); err != nil {
		t.Fatal(err)
	}
	plan, err := planDarwinAdminTrustRestore(ts, loginBackup, nil)
	if err == nil {
		t.Fatalf("plan state=%d, want an error for a missing backup directory", plan.state)
	}
}

// TestPlanDarwinAdminTrustRestore_BackupDirRemovedBeforeRecordRead checks
// that admin trust planning fails, rather than treating the backup as
// legacy, when the backup directory disappears after the initial directory
// check and before the admin trust record is read.
func TestPlanDarwinAdminTrustRestore_BackupDirRemovedBeforeRecordRead(t *testing.T) {
	ts := darwinRestoreFixtureBackup(t)
	writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	loginBackup, _, id, err := resolveDarwinLoginBackup(ts)
	if err != nil {
		t.Fatal(err)
	}
	orig := darwinAdminTrustBeforeRecordRead
	darwinAdminTrustBeforeRecordRead = func(string) {
		if err := os.RemoveAll(ts); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { darwinAdminTrustBeforeRecordRead = orig })

	plan, err := planDarwinAdminTrustRestore(ts, loginBackup, id)
	if err == nil {
		t.Fatalf("plan state=%d, want an error for a backup directory removed before the record read", plan.state)
	}
}

// TestPlanDarwinAdminTrustRestore_BackupDirReplaced checks that admin trust
// planning fails when the resolved backup directory is replaced by another
// backup directory between reading the login exports and planning the admin
// trust step, for both a timestamp backup and a flat backup.
func TestPlanDarwinAdminTrustRestore_BackupDirReplaced(t *testing.T) {
	for _, flat := range []bool{false, true} {
		name := "timestamp backup"
		if flat {
			name = "flat backup"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			selected := filepath.Join(root, "selected")
			login := selected
			if !flat {
				login = filepath.Join(selected, "login.keychain")
			}
			if err := os.MkdirAll(login, 0o700); err != nil {
				t.Fatal(err)
			}
			writeDarwinBackupCert(t, login)
			writeDarwinRestoreFixture(t, filepath.Join(selected, darwinAdminTrustBackupName), darwinAdminTrustFixture)

			loginBackup, _, id, err := resolveDarwinLoginBackup(selected)
			if err != nil {
				t.Fatal(err)
			}

			// Replace the selected directory with another backup that has
			// the absent marker.
			if err := os.Rename(selected, filepath.Join(root, "moved")); err != nil {
				t.Fatal(err)
			}
			replacementLogin := selected
			if !flat {
				replacementLogin = filepath.Join(selected, "login.keychain")
			}
			if err := os.MkdirAll(replacementLogin, 0o700); err != nil {
				t.Fatal(err)
			}
			writeDarwinRestoreFixture(t, filepath.Join(selected, darwinAdminTrustAbsentName), "")

			plan, err := planDarwinAdminTrustRestore(selected, loginBackup, id)
			if err == nil || !strings.Contains(err.Error(), "was replaced") {
				t.Fatalf("plan state=%d err=%v, want an error that the backup directory was replaced", plan.state, err)
			}
		})
	}
}

// TestPlanDarwinAdminTrustRestore_BackupDirReplacedBeforeExportRead checks
// that admin trust planning fails when the resolved backup directory is
// replaced by another backup with a valid recorded export after the record
// lookup and just before the recorded export bytes are read.
func TestPlanDarwinAdminTrustRestore_BackupDirReplacedBeforeExportRead(t *testing.T) {
	root := t.TempDir()
	ts := filepath.Join(root, "trustprune-backup-20261226T000000Z")
	if err := os.MkdirAll(filepath.Join(ts, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
	loginBackup, _, id, err := resolveDarwinLoginBackup(ts)
	if err != nil {
		t.Fatal(err)
	}

	orig := darwinAdminTrustBeforeExportRead
	darwinAdminTrustBeforeExportRead = func(string) {
		if err := os.Rename(ts, filepath.Join(root, "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(ts, "login.keychain"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinEmptyAdminTrustSettings)
	}
	t.Cleanup(func() { darwinAdminTrustBeforeExportRead = orig })

	plan, err := planDarwinAdminTrustRestore(ts, loginBackup, id)
	if err == nil || !strings.Contains(err.Error(), "was replaced") {
		t.Fatalf("plan state=%d err=%v, want an error that the backup directory was replaced", plan.state, err)
	}
}

// TestResolveDarwinLoginBackup_BackupDirReplacedAfterExportRead checks that
// reading the login backup fails when the resolved backup directory is
// replaced by another backup after the login exports are read and before the
// backup directory identity is recorded, for both a timestamp backup and a
// flat backup.
func TestResolveDarwinLoginBackup_BackupDirReplacedAfterExportRead(t *testing.T) {
	for _, flat := range []bool{false, true} {
		name := "timestamp backup"
		if flat {
			name = "flat backup"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			selected := filepath.Join(root, "selected")
			login := selected
			if !flat {
				login = filepath.Join(selected, "login.keychain")
			}
			if err := os.MkdirAll(login, 0o700); err != nil {
				t.Fatal(err)
			}
			writeDarwinBackupCert(t, login)
			writeDarwinRestoreFixture(t, filepath.Join(selected, darwinAdminTrustBackupName), darwinAdminTrustFixture)

			orig := darwinLoginBackupAfterExportRead
			darwinLoginBackupAfterExportRead = func(string) {
				if err := os.Rename(selected, filepath.Join(root, "moved")); err != nil {
					t.Fatal(err)
				}
				replacementLogin := selected
				if !flat {
					replacementLogin = filepath.Join(selected, "login.keychain")
				}
				if err := os.MkdirAll(replacementLogin, 0o700); err != nil {
					t.Fatal(err)
				}
				writeDarwinRestoreFixture(t, filepath.Join(selected, darwinAdminTrustAbsentName), "")
			}
			t.Cleanup(func() { darwinLoginBackupAfterExportRead = orig })

			_, _, _, err := resolveDarwinLoginBackup(selected)
			if err == nil || !strings.Contains(err.Error(), "was replaced") {
				t.Fatalf("err=%v, want an error that the backup directory was replaced", err)
			}
		})
	}
}

// TestResolveDarwinLoginBackup_SymlinkedChildRejected checks that a timestamp
// backup whose login.keychain child is a symlink to another backup's
// login.keychain is rejected, while passing that symlinked login.keychain
// path directly still resolves it and keeps its parent as the record
// directory.
func TestResolveDarwinLoginBackup_SymlinkedChildRejected(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "trustprune-backup-20261226T000000Z")
	b := filepath.Join(root, "trustprune-backup-20261225T000000Z")
	for _, ts := range []string{a, b} {
		if err := os.MkdirAll(ts, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(b, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, filepath.Join(b, "login.keychain"))
	child := filepath.Join(a, "login.keychain")
	darwinRestoreSymlink(t, filepath.Join(b, "login.keychain"), child)

	_, _, _, err := resolveDarwinLoginBackup(a)
	if err == nil || !strings.Contains(err.Error(), child) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err=%v, want an error naming the symlinked child %s", err, child)
	}

	loginBackup, exports, _, err := resolveDarwinLoginBackup(child)
	if err != nil {
		t.Fatalf("direct login.keychain symlink: %v", err)
	}
	// The parent of a login.keychain path is resolved, which on macOS
	// rewrites /var to /private/var.
	wantLogin := filepath.Join(darwinRestoreRealPath(t, a), "login.keychain")
	if len(exports) != 1 || loginBackup != wantLogin {
		t.Fatalf("direct login.keychain symlink: loginBackup=%s exports=%d, want %s with one export", loginBackup, len(exports), wantLogin)
	}
	dir, err := darwinAdminTrustRecordDir(child, loginBackup)
	if err != nil {
		t.Fatal(err)
	}
	if dir != darwinRestoreRealPath(t, a) {
		t.Fatalf("record dir=%s, want %s", dir, a)
	}
}

// TestResolveDarwinLoginBackup_ChildReplacedAfterExportRead checks that
// reading a timestamp backup fails when its login.keychain child is replaced
// after the login exports are read and before the backup directory identity
// is checked again.
func TestResolveDarwinLoginBackup_ChildReplacedAfterExportRead(t *testing.T) {
	root := t.TempDir()
	ts := filepath.Join(root, "trustprune-backup-20261226T000000Z")
	login := filepath.Join(ts, "login.keychain")
	if err := os.MkdirAll(login, 0o700); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, login)

	orig := darwinLoginBackupAfterExportRead
	darwinLoginBackupAfterExportRead = func(string) {
		if err := os.Rename(login, filepath.Join(root, "moved-login")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(login, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { darwinLoginBackupAfterExportRead = orig })

	_, _, _, err := resolveDarwinLoginBackup(ts)
	if err == nil || !strings.Contains(err.Error(), "was replaced") {
		t.Fatalf("err=%v, want an error that the login keychain backup was replaced", err)
	}
}

// TestResolveDarwinLoginBackup_SymlinkedChildCreatedAfterCheck checks that a
// timestamp backup whose login.keychain child is absent when it is checked
// does not read that child if a symlink to another backup's login.keychain
// is created there before the exports would be read.
func TestResolveDarwinLoginBackup_SymlinkedChildCreatedAfterCheck(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "trustprune-backup-20261226T000000Z")
	b := filepath.Join(root, "trustprune-backup-20261225T000000Z")
	if err := os.MkdirAll(a, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(b, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, filepath.Join(b, "login.keychain"))

	orig := darwinLoginBackupBeforeExportRead
	darwinLoginBackupBeforeExportRead = func(login string) {
		if err := os.Symlink(filepath.Join(b, "login.keychain"), login); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("cannot create a symlink on Windows: %v", err)
			}
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { darwinLoginBackupBeforeExportRead = orig })

	loginBackup, exports, _, err := resolveDarwinLoginBackup(a)
	if err == nil {
		t.Fatalf("loginBackup=%s exports=%d, want an error instead of reading the symlinked child", loginBackup, len(exports))
	}
}

func TestDarwinRestore_DeniedAdminImportRestoresOnlyLogin(t *testing.T) {
	for _, record := range []string{darwinAdminTrustBackupName, darwinAdminTrustAbsentName} {
		t.Run(record, func(t *testing.T) {
			setDarwinHome(t)
			st := stubDarwinRestoreCalls(t)
			ts := darwinRestoreFixtureBackup(t)
			content := ""
			if record == darwinAdminTrustBackupName {
				content = darwinAdminTrustFixture
			}
			writeDarwinRestoreFixture(t, filepath.Join(ts, record), content)
			darwinAdminTrustImport = func(string) ([]byte, error) {
				return []byte("sudo: a password is required"), errors.New("exit status 1")
			}
			// Restore through an alias and retarget it while the import runs.
			// The retry command must still name the backup that was read.
			alias := filepath.Join(filepath.Dir(filepath.Dir(ts)), "alias")
			if err := os.Symlink(ts, alias); err != nil {
				t.Fatal(err)
			}
			other := darwinRestoreFixtureBackup(t)
			importer := darwinAdminTrustImport
			darwinAdminTrustImport = func(path string) ([]byte, error) {
				if err := os.Remove(alias); err != nil {
					t.Error(err)
				} else if err := os.Symlink(other, alias); err != nil {
					t.Error(err)
				}
				return importer(path)
			}
			err := (darwinStore{}).Restore(alias)
			if err == nil {
				t.Fatal("denied admin import returned success")
			}
			if len(st.loginDirs) != 1 || st.loginDirs[0] != darwinRestoreRealPath(t, filepath.Join(ts, "login.keychain")) {
				t.Errorf("login restore dirs=%v, want the selected backup's login keychain", st.loginDirs)
			}
			if st.legacy != 0 {
				t.Errorf("legacy admin trust reset ran %d times", st.legacy)
			}
			for _, want := range []string{"partial restore", "only login keychain certificates", "admin trust settings were NOT restored", "trustprune restore --backup '" + darwinRestoreRealPath(t, filepath.Join(ts, "login.keychain")) + "'"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

func TestDarwinRestore_OtherImportFailuresAndDeniedRecoveryFailure(t *testing.T) {
	setDarwinHome(t)
	st := stubDarwinRestoreCalls(t)
	ts := darwinRestoreFixtureBackup(t)
	writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)

	darwinAdminTrustImport = func(string) ([]byte, error) {
		return []byte("The authorization was canceled by the user."), errors.New("exit status 1")
	}
	darwinRestoreLoginKeychain = func(string, []darwinLoginExport) error {
		return errors.New("login keychain unavailable")
	}
	err := (darwinStore{}).Restore(ts)
	if err == nil || !strings.Contains(err.Error(), "login keychain unavailable") ||
		!strings.Contains(err.Error(), "admin trust settings were NOT restored") ||
		strings.Contains(err.Error(), "only login keychain certificates") {
		t.Fatalf("login failure error=%v", err)
	}

	darwinRestoreLoginKeychain = func(dir string, _ []darwinLoginExport) error {
		st.loginDirs = append(st.loginDirs, dir)
		return nil
	}
	darwinAdminTrustImport = func(string) ([]byte, error) {
		return nil, &os.PathError{Op: "fork/exec", Path: "/usr/bin/sudo", Err: os.ErrPermission}
	}
	err = (darwinStore{}).Restore(ts)
	if err == nil {
		t.Fatal("expected launch error")
	}
	if errors.Is(err, errDarwinAdminTrustDenied) || strings.Contains(err.Error(), "partial restore") || len(st.loginDirs) != 0 {
		t.Fatalf("launch error treated as an authorization denial: err=%v login=%v", err, st.loginDirs)
	}

	darwinAdminTrustImport = func(string) ([]byte, error) {
		return []byte("invalid trust settings"), errors.New("exit status 1")
	}
	if err := (darwinStore{}).Restore(ts); err == nil {
		t.Fatal("expected import error")
	}
	if len(st.loginDirs) != 0 {
		t.Fatalf("login keychain restored after another import failure: %v", st.loginDirs)
	}
}

func TestDarwinRestore_DeniedAdminImportRetryPreservesTrailingSpace(t *testing.T) {
	setDarwinHome(t)
	st := stubDarwinRestoreCalls(t)
	root := darwinRestoreRealPath(t, t.TempDir())
	flat := filepath.Join(root, "flat ")
	if err := os.Mkdir(flat, 0o700); err != nil {
		t.Fatal(err)
	}
	data := discoverRead(t, "localcert.pem")
	certs, err := certutil.ParsePEM(data)
	if err != nil || len(certs) == 0 {
		t.Fatalf("read test certificate: %v", err)
	}
	name := certutil.GetHexSHA256Fingerprint(*certs[0]) + ".crt"
	if err := os.WriteFile(filepath.Join(flat, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	writeDarwinRestoreFixture(t, filepath.Join(flat, darwinAdminTrustAbsentName), "")

	imports := 0
	darwinAdminTrustImport = func(string) ([]byte, error) {
		imports++
		return []byte("sudo: a password is required"), errors.New("exit status 1")
	}
	err = (darwinStore{}).Restore(flat)
	if err == nil {
		t.Fatal("denied admin import returned success")
	}
	_, retry, ok := strings.Cut(err.Error(), "run trustprune restore --backup '")
	if !ok {
		t.Fatalf("no retry command in %v", err)
	}
	retry, _, ok = strings.Cut(retry, "' as the same user")
	if !ok {
		t.Fatalf("unterminated retry command in %v", err)
	}
	if want := flat + string(os.PathSeparator); retry != want {
		t.Fatalf("retry path %q, want %q", retry, want)
	}

	// Retry with the same trimming that the restore command applies.
	darwinAdminTrustImport = func(string) ([]byte, error) {
		imports++
		return nil, nil
	}
	st.loginDirs = nil
	if err := (darwinStore{}).Restore(strings.TrimSpace(retry)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if imports != 2 {
		t.Errorf("admin imports=%d, want 2", imports)
	}
	if len(st.loginDirs) != 1 || st.loginDirs[0] != flat {
		t.Errorf("retry login dirs=%q, want %q", st.loginDirs, flat)
	}
}
