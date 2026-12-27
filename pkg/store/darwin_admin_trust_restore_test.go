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

package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// darwinRestoreFixtureBackup makes a backup timestamp directory with an
// empty login.keychain/ directory, which restore accepts as a backup of
// zero login certificates, and returns the timestamp directory.
func darwinRestoreFixtureBackup(t *testing.T) string {
	t.Helper()
	ts := filepath.Join(t.TempDir(), "darwin", "trustprune-backup-20261226T000000Z")
	if err := os.MkdirAll(filepath.Join(ts, "login.keychain"), 0o700); err != nil {
		t.Fatal(err)
	}
	return ts
}

func writeDarwinRestoreFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPlanDarwinAdminTrustRestore_States(t *testing.T) {
	t.Run("recorded", func(t *testing.T) {
		ts := darwinRestoreFixtureBackup(t)
		plist := filepath.Join(ts, darwinAdminTrustBackupName)
		writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
		for _, where := range []string{ts, filepath.Join(ts, "login.keychain")} {
			plan, err := planDarwinAdminTrustRestore(where, filepath.Join(ts, "login.keychain"))
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			if plan.state != darwinAdminTrustRecorded || plan.plist != plist {
				t.Fatalf("%s: state=%d plist=%q, want recorded %q", where, plan.state, plan.plist, plist)
			}
			if d := plan.dryRunDetail(); !strings.Contains(d, plist) || !strings.Contains(d, "trust-settings-import -d") {
				t.Fatalf("dry-run detail %q", d)
			}
		}
	})
	t.Run("absent", func(t *testing.T) {
		ts := darwinRestoreFixtureBackup(t)
		writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		plan, err := planDarwinAdminTrustRestore(filepath.Join(ts, "login.keychain"), filepath.Join(ts, "login.keychain"))
		if err != nil {
			t.Fatal(err)
		}
		if plan.state != darwinAdminTrustAbsent {
			t.Fatalf("state=%d, want absent", plan.state)
		}
		if d := plan.dryRunDetail(); !strings.Contains(d, "clear admin trust settings") || !strings.Contains(d, darwinAdminTrustAbsentName) {
			t.Fatalf("dry-run detail %q", d)
		}
	})
	t.Run("legacy", func(t *testing.T) {
		ts := darwinRestoreFixtureBackup(t)
		plan, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain"))
		if err != nil {
			t.Fatal(err)
		}
		if plan.state != darwinAdminTrustNotRecorded {
			t.Fatalf("state=%d, want not recorded", plan.state)
		}
		if d := plan.dryRunDetail(); !strings.Contains(d, "no admin trust settings recorded") {
			t.Fatalf("dry-run detail %q", d)
		}
	})
	t.Run("flat directory", func(t *testing.T) {
		flat := t.TempDir()
		plan, err := planDarwinAdminTrustRestore(flat, flat)
		if err != nil {
			t.Fatal(err)
		}
		if plan.state != darwinAdminTrustNotRecorded {
			t.Fatalf("state=%d, want not recorded", plan.state)
		}
	})
}

func TestPlanDarwinAdminTrustRestore_RejectsBadRecords(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, ts string)
		want  string
	}{
		{"both files", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		}, "both"},
		{"empty export", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), "")
		}, "empty"},
		{"corrupt export", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), "not a property list")
		}, "not a valid trust settings property list"},
		{"truncated export", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture[:len(darwinAdminTrustFixture)/2])
		}, "not a valid trust settings property list"},
		{"non-dict root", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), `<plist version="1.0"><array/></plist>`)
		}, "not <dict>"},
		{"export is a directory", func(t *testing.T, ts string) {
			if err := os.Mkdir(filepath.Join(ts, darwinAdminTrustBackupName), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := darwinRestoreFixtureBackup(t)
			tc.setup(t, ts)
			_, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain"))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestPlanDarwinAdminTrustRestore_UnreadableExport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not make a file unreadable with chmod")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read a file with mode 0000")
	}
	ts := darwinRestoreFixtureBackup(t)
	plist := filepath.Join(ts, darwinAdminTrustBackupName)
	writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
	if err := os.Chmod(plist, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(plist, 0o600) })
	if _, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain")); err == nil {
		t.Fatal("expected an error for an unreadable export")
	}
}

// recordingAdminTrustImport records the files passed to it and their
// contents, standing in for security trust-settings-import -d.
type recordingAdminTrustImport struct {
	paths    []string
	contents []string
	err      error
}

func (r *recordingAdminTrustImport) run(path string) ([]byte, error) {
	r.paths = append(r.paths, path)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r.contents = append(r.contents, string(data))
	if r.err != nil {
		return []byte("SecTrustSettingsImportExternalRepresentation: invalid trust settings"), r.err
	}
	return []byte("...Trust Settings imported successfully.\n"), nil
}

func TestDarwinAdminTrustRestoreApply(t *testing.T) {
	t.Run("recorded imports the export", func(t *testing.T) {
		ts := darwinRestoreFixtureBackup(t)
		plist := filepath.Join(ts, darwinAdminTrustBackupName)
		writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
		rec := &recordingAdminTrustImport{}
		plan := darwinAdminTrustRestore{state: darwinAdminTrustRecorded, plist: plist}
		if err := plan.apply(rec.run); err != nil {
			t.Fatal(err)
		}
		if len(rec.paths) != 1 || rec.paths[0] != plist || rec.contents[0] != darwinAdminTrustFixture {
			t.Fatalf("imports=%v, want one import of %s", rec.paths, plist)
		}
	})
	t.Run("absent imports an empty record", func(t *testing.T) {
		rec := &recordingAdminTrustImport{}
		plan := darwinAdminTrustRestore{state: darwinAdminTrustAbsent}
		if err := plan.apply(rec.run); err != nil {
			t.Fatal(err)
		}
		if len(rec.paths) != 1 || rec.contents[0] != darwinEmptyAdminTrustSettings {
			t.Fatalf("imports=%v contents=%q, want one empty record", rec.paths, rec.contents)
		}
		if _, err := os.Lstat(rec.paths[0]); !os.IsNotExist(err) {
			t.Fatalf("temporary empty record %s was not removed: %v", rec.paths[0], err)
		}
		if err := checkDarwinTrustSettingsPlist([]byte(darwinEmptyAdminTrustSettings)); err != nil {
			t.Fatalf("empty record is not a valid property list: %v", err)
		}
	})
	t.Run("legacy imports nothing", func(t *testing.T) {
		rec := &recordingAdminTrustImport{}
		plan := darwinAdminTrustRestore{state: darwinAdminTrustNotRecorded}
		if err := plan.apply(rec.run); err != nil {
			t.Fatal(err)
		}
		if len(rec.paths) != 0 {
			t.Fatalf("imports=%v, want none", rec.paths)
		}
	})
	t.Run("import failure is reported", func(t *testing.T) {
		ts := darwinRestoreFixtureBackup(t)
		plist := filepath.Join(ts, darwinAdminTrustBackupName)
		writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
		rec := &recordingAdminTrustImport{err: errors.New("exit status 1")}
		plan := darwinAdminTrustRestore{state: darwinAdminTrustRecorded, plist: plist}
		err := plan.apply(rec.run)
		if err == nil || !strings.Contains(err.Error(), "trust-settings-import -d") || !strings.Contains(err.Error(), "invalid trust settings") {
			t.Fatalf("err=%v, want import failure with security output", err)
		}
	})
}
