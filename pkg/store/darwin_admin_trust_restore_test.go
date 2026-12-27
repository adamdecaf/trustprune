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
	"encoding/hex"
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

// darwinRestoreRealPath returns path with symlinks resolved, as the admin
// trust settings record lookup does. On macOS the temp directory is under
// /var, a symlink to /private/var, and on Windows it can use a short name.
func darwinRestoreRealPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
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
			if plan.state != darwinAdminTrustRecorded || plan.plist != darwinRestoreRealPath(t, plist) {
				t.Fatalf("%s: state=%d plist=%q, want recorded %q", where, plan.state, plan.plist, plist)
			}
			if d := plan.dryRunDetail(); !strings.Contains(d, darwinRestoreRealPath(t, plist)) || !strings.Contains(d, "trust-settings-import -d") {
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

func darwinRestoreSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a symlink on Windows: %v", err)
		}
		t.Fatal(err)
	}
}

// TestPlanDarwinAdminTrustRestore_SymlinkedLoginKeychain checks that a
// restore path that is a symlink under another name to a timestamp
// backup's login.keychain directory finds the admin trust settings record
// in the real timestamp directory.
func TestPlanDarwinAdminTrustRestore_SymlinkedLoginKeychain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, ts string)
		want    darwinAdminTrustState
		wantErr string
	}{
		{"recorded", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
		}, darwinAdminTrustRecorded, ""},
		{"absent", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		}, darwinAdminTrustAbsent, ""},
		{"both files", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), darwinAdminTrustFixture)
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
		}, 0, "both"},
		{"invalid export", func(t *testing.T, ts string) {
			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustBackupName), "not a property list")
		}, 0, "not a valid trust settings property list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := darwinRestoreFixtureBackup(t)
			tc.setup(t, ts)
			alias := filepath.Join(t.TempDir(), "alias")
			darwinRestoreSymlink(t, filepath.Join(ts, "login.keychain"), alias)
			plan, err := planDarwinAdminTrustRestore(alias, alias)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v, want error mentioning %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if plan.state != tc.want {
				t.Fatalf("state=%d, want %d", plan.state, tc.want)
			}
			if tc.want == darwinAdminTrustRecorded && plan.plist != darwinRestoreRealPath(t, filepath.Join(ts, darwinAdminTrustBackupName)) {
				t.Fatalf("plist=%q, want the record in %s", plan.plist, ts)
			}
		})
	}
}

func darwinBinaryPlistFixture(t *testing.T, hexData string) []byte {
	t.Helper()
	data, err := hex.DecodeString(hexData)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCheckDarwinTrustSettingsPlist(t *testing.T) {
	// Written by Python plistlib in binary format.
	binaryDict := "62706c6973743030d20102030b5974727573744c6973745c747275737456657273696f6ed104055f102830313233343536373839414243444546303132333435363738394142434445463031323334353637d106075d747275737453657474696e6773a108d1090a5f10176b536563547275737453657474696e6773526573756c7410031001080d172427525563656882840000000000000101000000000000000c00000000000000000000000000000086"
	binaryEmptyDict := "62706c6973743030d2010203045974727573744c6973745c747275737456657273696f6ed01001080d1724250000000000000101000000000000000500000000000000000000000000000027"
	binaryArray := "62706c6973743030a2010210011002080b0d000000000000010100000000000000030000000000000000000000000000000f"
	full := darwinBinaryPlistFixture(t, binaryDict)

	for _, tc := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{"xml fixture", []byte(darwinAdminTrustFixture), true},
		{"empty xml dict", []byte(`<?xml version="1.0"?><plist version="1.0"><dict/></plist>`), true},
		{"xml with comment", []byte(`<plist version="1.0"><!-- c --><dict><key>a</key><string>x > y</string></dict></plist>`), true},
		{"binary dict", full, true},
		{"binary empty dict", darwinBinaryPlistFixture(t, binaryEmptyDict), true},
		{"bare bplist00", []byte("bplist00"), false},
		{"truncated binary", full[:len(full)-10], false},
		{"binary without trailer", full[:len(full)-32], false},
		{"binary array root", darwinBinaryPlistFixture(t, binaryArray), false},
		{"mismatched xml", []byte(`<plist><dict><array></dict></plist>`), false},
		{"truncated xml", []byte(darwinAdminTrustFixture[:len(darwinAdminTrustFixture)/2]), false},
		{"xml array root", []byte(`<plist version="1.0"><array/></plist>`), false},
		{"xml two roots", []byte(`<plist><dict/></plist><plist><dict/></plist>`), false},
		{"text", []byte("not a property list"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDarwinTrustSettingsPlist(tc.data)
			if tc.ok && err != nil {
				t.Fatalf("rejected valid property list: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted invalid property list")
			}
		})
	}
}
