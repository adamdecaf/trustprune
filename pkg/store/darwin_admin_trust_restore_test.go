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
			plan, err := planDarwinAdminTrustRestore(where, filepath.Join(ts, "login.keychain"), nil)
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
		plan, err := planDarwinAdminTrustRestore(filepath.Join(ts, "login.keychain"), filepath.Join(ts, "login.keychain"), nil)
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
		plan, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain"), nil)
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
		plan, err := planDarwinAdminTrustRestore(flat, flat, nil)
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
			_, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain"), nil)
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
	if _, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain"), nil); err == nil {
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
		plan := darwinAdminTrustRestore{state: darwinAdminTrustRecorded, plist: plist, data: []byte(darwinAdminTrustFixture)}
		if err := plan.apply(rec.run); err != nil {
			t.Fatal(err)
		}
		if len(rec.paths) != 1 || rec.paths[0] == plist || filepath.Base(rec.paths[0]) != darwinAdminTrustBackupName || rec.contents[0] != darwinAdminTrustFixture {
			t.Fatalf("imports=%v, want one import of a private copy of %s", rec.paths, plist)
		}
		if _, err := os.Lstat(rec.paths[0]); !os.IsNotExist(err) {
			t.Fatalf("temporary copy %s was not removed: %v", rec.paths[0], err)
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
		plan := darwinAdminTrustRestore{state: darwinAdminTrustRecorded, plist: plist, data: []byte(darwinAdminTrustFixture)}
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
			plan, err := planDarwinAdminTrustRestore(alias, alias, nil)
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
	binaryOnlyEmptyDict := "62706c6973743030d0080000000000000101000000000000000100000000000000000000000000000009"
	binaryBig := "62706c6973743030d3010203041978536172725974727573744c6973745175af101405060708090a0b0c0d0e0f1011121314151617181000100110021003100410051006100710081009100a100b100c100d100e100f1010101110121013df10141a1b1c1d1e1f202122232425262728292a2b2c2d2e3f4245484b4e5154575a5d606366696c6f72755f1028303030303030303030303030303030303030303030303030303030303030303030303030303030305f1028303030303030303030303030303030303030303030303030303030303030303030303030303030315f1028303030303030303030303030303030303030303030303030303030303030303030303030303030325f1028303030303030303030303030303030303030303030303030303030303030303030303030303030335f1028303030303030303030303030303030303030303030303030303030303030303030303030303030345f1028303030303030303030303030303030303030303030303030303030303030303030303030303030355f1028303030303030303030303030303030303030303030303030303030303030303030303030303030365f1028303030303030303030303030303030303030303030303030303030303030303030303030303030375f1028303030303030303030303030303030303030303030303030303030303030303030303030303030385f1028303030303030303030303030303030303030303030303030303030303030303030303030303030395f1028303030303030303030303030303030303030303030303030303030303030303030303030303030615f1028303030303030303030303030303030303030303030303030303030303030303030303030303030625f1028303030303030303030303030303030303030303030303030303030303030303030303030303030635f1028303030303030303030303030303030303030303030303030303030303030303030303030303030645f1028303030303030303030303030303030303030303030303030303030303030303030303030303030655f1028303030303030303030303030303030303030303030303030303030303030303030303030303030665f1028303030303030303030303030303030303030303030303030303030303030303030303030303031305f1028303030303030303030303030303030303030303030303030303030303030303030303030303031315f1028303030303030303030303030303030303030303030303030303030303030303030303030303031325f102830303030303030303030303030303030303030303030303030303030303030303030303030303133d12f305d747275737453657474696e6773a131d732333435363738393a3b3c083d3e5162516454646174615f101d6b536563547275737453657474696e6773506f6c696379537472696e675f10176b536563547275737453657474696e6773526573756c74516e5172093341c1de0c400000004378797a6b006800e9006c006c006f002000260020003c0078003e130000010000000000233ff8000000000000d12f40a141d732333435363738393a3b3c083d3ed12f43a144d732333435363738393a3b3c083d3ed12f46a147d732333435363738393a3b3c083d3ed12f49a14ad732333435363738393a3b3c083d3ed12f4ca14dd732333435363738393a3b3c083d3ed12f4fa150d732333435363738393a3b3c083d3ed12f52a153d732333435363738393a3b3c083d3ed12f55a156d732333435363738393a3b3c083d3ed12f58a159d732333435363738393a3b3c083d3ed12f5ba15cd732333435363738393a3b3c083d3ed12f5ea15fd732333435363738393a3b3c083d3ed12f61a162d732333435363738393a3b3c083d3ed12f64a165d732333435363738393a3b3c083d3ed12f67a168d732333435363738393a3b3c083d3ed12f6aa16bd732333435363738393a3b3c083d3ed12f6da16ed732333435363738393a3b3c083d3ed12f70a171d732333435363738393a3b3c083d3ed12f73a174d732333435363738393a3b3c083d3ed12f76a177d732333435363738393a3b3c083d3e62d83dde000008000f0013001d001f00360038003a003c003e00400042004400460048004a004c004e00500052005400560058005a005c005e008900b400df010a01350160018b01b601e1020c02370262028d02b802e3030e03390364038f03ba03e503e803f603f804070409040b04100430044a044c044e044f0458045c0473047c04850488048a0499049c049e04ad04b004b204c104c404c604d504d804da04e904ec04ee04fd0500050205110514051605250528052a0539053c053e054d0550055205610564056605750578057a0589058c058e059d05a005a205b105b405b605c505c805ca05d905dc05de05ed05f005f206010000000000000201000000000000007900000000000000000000000000000606"
	// The empty-dictionary fixture with its 0xd0 marker changed to 0xd1,
	// which declares one key-value pair that is not present.
	binaryMissingEntry := "62706c6973743030d1080000000000000101000000000000000100000000000000000000000000000009"
	// A dictionary declaring one entry with only its key ref before the
	// offset table, so the value ref is missing.
	binaryTruncatedRefs := "62706c6973743030d10108000000000000010100000000000000010000000000000000000000000000000a"
	// A dictionary with one entry whose value ref 0x7f is beyond the object count.
	binaryBadRef := "62706c6973743030d1017f516b080b000000000000010100000000000000020000000000000000000000000000000d"
	// A string declaring 5 characters with only 2 present.
	binaryTruncatedString := "62706c6973743030d10102516b556162080b0d0000000000000101000000000000000300000000000000000000000000000010"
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
		{"binary empty dict 0xd0", darwinBinaryPlistFixture(t, binaryOnlyEmptyDict), true},
		{"binary with nested containers and extended counts", darwinBinaryPlistFixture(t, binaryBig), true},
		{"xml without BOM", []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>`), true},
		{"xml with UTF-8 BOM", append([]byte{0xef, 0xbb, 0xbf}, []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>`)...), true},
		{"xml single-quoted attribute", []byte(`<plist version='1.0'><dict/></plist>`), true},
		{"xml spaced attribute", []byte(`<plist version = "1.0" ><dict /></plist>`), true},
		{"xml entities", []byte(`<plist version="1.0"><dict><key>a&amp;b</key><string>&lt;&#65;&#x1F600;&apos;&quot;&gt;</string></dict></plist>`), true},
		{"bare bplist00", []byte("bplist00"), false},
		{"truncated binary", full[:len(full)-10], false},
		{"binary without trailer", full[:len(full)-32], false},
		{"binary array root", darwinBinaryPlistFixture(t, binaryArray), false},
		{"mismatched xml", []byte(`<plist><dict><array></dict></plist>`), false},
		{"truncated xml", []byte(darwinAdminTrustFixture[:len(darwinAdminTrustFixture)/2]), false},
		{"xml array root", []byte(`<plist version="1.0"><array/></plist>`), false},
		{"xml two roots", []byte(`<plist><dict/></plist><plist><dict/></plist>`), false},
		{"text", []byte("not a property list"), false},
		{"binary dict declaring a missing entry", darwinBinaryPlistFixture(t, binaryMissingEntry), false},
		{"binary dict with truncated refs", darwinBinaryPlistFixture(t, binaryTruncatedRefs), false},
		{"binary reference out of range", darwinBinaryPlistFixture(t, binaryBadRef), false},
		{"binary truncated string", darwinBinaryPlistFixture(t, binaryTruncatedString), false},
		{"xml bare ampersand", []byte(`<plist><dict><key>a</key><string>&</string></dict></plist>`), false},
		{"xml unterminated entity", []byte(`<plist><dict><key>a</key><string>&amp</string></dict></plist>`), false},
		{"xml unknown entity", []byte(`<plist><dict><key>a</key><string>&nbsp;</string></dict></plist>`), false},
		{"xml bare ampersand in attribute", []byte(`<plist version="1&"><dict/></plist>`), false},
		{"xml unquoted attribute value", []byte(`<plist version=1.0><dict/></plist>`), false},
		{"xml attribute without value", []byte(`<plist foo><dict/></plist>`), false},
		{"xml attribute without leading whitespace", []byte(`<plist version="1.0"foo="x"><dict/></plist>`), false},
		{"xml trailing garbage in tag", []byte(`<plist version="1.0" x><dict/></plist>`), false},
		{"xml unpaired key", []byte(`<plist><dict><key>a</key></dict></plist>`), false},
		{"xml value without key", []byte(`<plist><dict><string>a</string></dict></plist>`), false},
		{"xml unknown element in dict", []byte(`<plist><dict><key>a</key><foo/></dict></plist>`), false},
		{"xml unknown element in array", []byte(`<plist><dict><key>a</key><array><foo/></array></dict></plist>`), false},
		{"xml stray text in dict", []byte(`<plist><dict>stray</dict></plist>`), false},
		{"xml stray text in array", []byte(`<plist><dict><key>a</key><array>stray</array></dict></plist>`), false},
		{"xml key in array", []byte(`<plist><dict><key>a</key><array><key>b</key></array></dict></plist>`), false},
		{"xml nested dict with unpaired key", []byte(`<plist><dict><key>a</key><dict><key>b</key></dict></dict></plist>`), false},
		{"xml nested array with unknown element", []byte(`<plist><dict><key>a</key><array><array><foo/></array></array></dict></plist>`), false},
		{"xml element inside string", []byte(`<plist><dict><key>a</key><string><b/></string></dict></plist>`), false},
		{"xml text inside true", []byte(`<plist><dict><key>a</key><true>x</true></dict></plist>`), false},
		{"xml repeated attribute", []byte(`<plist version="1" version="2"><dict/></plist>`), false},
		{"xml nested containers", []byte(`<plist version="1.0"><dict><key>a</key><array><dict><key>b</key><true/><key>f</key><false></false><key>i</key><integer>3</integer></dict><string>x</string></array><key>c</key><data>AAAA</data></dict></plist>`), true},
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

// TestCheckDarwinTrustSettingsPlist_ErrorReasons checks that malformed binary
// fixtures and XML attributes fail for the intended reason, not earlier at
// trailer validation.
func TestCheckDarwinTrustSettingsPlist_ErrorReasons(t *testing.T) {
	for _, tc := range []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{"binary dict with truncated refs", darwinBinaryPlistFixture(t, "62706c6973743030d10108000000000000010100000000000000010000000000000000000000000000000a"), "truncated binary property list object references"},
		{"binary reference out of range", darwinBinaryPlistFixture(t, "62706c6973743030d1017f516b080b000000000000010100000000000000020000000000000000000000000000000d"), "object reference is out of range"},
		{"binary truncated string", darwinBinaryPlistFixture(t, "62706c6973743030d10102516b556162080b0d0000000000000101000000000000000300000000000000000000000000000010"), "truncated binary property list data or string"},
		{"xml unquoted attribute value", []byte(`<plist version=1.0><dict/></plist>`), "not quoted"},
		{"xml attribute without value", []byte(`<plist foo><dict/></plist>`), "no value"},
		{"xml attribute without leading whitespace", []byte(`<plist version="1.0"foo="x"><dict/></plist>`), "preceded by whitespace"},
		{"xml trailing garbage in tag", []byte(`<plist version="1.0" x><dict/></plist>`), "no value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDarwinTrustSettingsPlist(tc.data)
			if err == nil {
				t.Fatal("accepted invalid property list")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestPlanDarwinAdminTrustRestore_LoginKeychainSymlink checks that a restore
// path named login.keychain that is itself a symlink still reads the admin
// trust settings record from its own parent timestamp directory, whether the
// symlink points to a differently named directory or to another backup's
// login.keychain.
func TestPlanDarwinAdminTrustRestore_LoginKeychainSymlink(t *testing.T) {
	for _, target := range []string{"certs", "other login.keychain"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			ts := filepath.Join(root, "darwin", "trustprune-backup-20261226T000000Z")
			if err := os.MkdirAll(ts, 0o700); err != nil {
				t.Fatal(err)
			}
			var dest string
			if target == "certs" {
				dest = filepath.Join(root, "certs")
			} else {
				other := filepath.Join(root, "darwin", "trustprune-backup-20261225T000000Z")
				dest = filepath.Join(other, "login.keychain")
				// The other backup records the absent marker, which the
				// selected backup must not pick up.
				if err := os.MkdirAll(other, 0o700); err != nil {
					t.Fatal(err)
				}
				writeDarwinRestoreFixture(t, filepath.Join(other, darwinAdminTrustAbsentName), "")
			}
			if err := os.MkdirAll(dest, 0o700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(ts, "login.keychain")
			darwinRestoreSymlink(t, dest, link)

			plan := func() (darwinAdminTrustRestore, error) {
				return planDarwinAdminTrustRestore(link, link, nil)
			}
			got, err := plan()
			if err != nil || got.state != darwinAdminTrustNotRecorded {
				t.Fatalf("no record: state=%d err=%v, want not recorded", got.state, err)
			}

			plist := filepath.Join(ts, darwinAdminTrustBackupName)
			writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
			got, err = plan()
			if err != nil {
				t.Fatal(err)
			}
			if got.state != darwinAdminTrustRecorded || got.plist != darwinRestoreRealPath(t, plist) {
				t.Fatalf("recorded: state=%d plist=%q, want recorded %q", got.state, got.plist, plist)
			}

			writeDarwinRestoreFixture(t, filepath.Join(ts, darwinAdminTrustAbsentName), "")
			if _, err := plan(); err == nil || !strings.Contains(err.Error(), "both") {
				t.Fatalf("both files: err=%v, want both-files error", err)
			}
			if err := os.Remove(plist); err != nil {
				t.Fatal(err)
			}
			got, err = plan()
			if err != nil || got.state != darwinAdminTrustAbsent {
				t.Fatalf("absent: state=%d err=%v, want absent", got.state, err)
			}
		})
	}
}

// TestPlanDarwinAdminTrustRestore_SymlinkThenDotDot checks that a restore
// path with ".." after a symlink is resolved by the filesystem, so the
// admin trust settings record is read from the directory the path really
// names.
func TestPlanDarwinAdminTrustRestore_SymlinkThenDotDot(t *testing.T) {
	// root/
	//   admin-trust-settings.absent      (must not be read)
	//   alias -> real/inner
	//   real/
	//     admin-trust-settings.plist
	//     inner/
	//     login.keychain/
	//     other -> real/login.keychain
	root := t.TempDir()
	real := filepath.Join(root, "real")
	for _, d := range []string{filepath.Join(real, "inner"), filepath.Join(real, "login.keychain")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	plist := filepath.Join(real, darwinAdminTrustBackupName)
	writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
	writeDarwinRestoreFixture(t, filepath.Join(root, darwinAdminTrustAbsentName), "")
	darwinRestoreSymlink(t, filepath.Join("real", "inner"), filepath.Join(root, "alias"))
	darwinRestoreSymlink(t, "login.keychain", filepath.Join(real, "other"))

	sep := string(filepath.Separator)
	for _, tc := range []struct {
		name string
		path string
	}{
		{"login.keychain after symlink and ..", root + sep + "alias" + sep + ".." + sep + "login.keychain"},
		{"alternate name after symlink and ..", root + sep + "alias" + sep + ".." + sep + "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := planDarwinAdminTrustRestore(tc.path, tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if plan.state != darwinAdminTrustRecorded || plan.plist != darwinRestoreRealPath(t, plist) {
				t.Fatalf("state=%d plist=%q, want recorded %q", plan.state, plan.plist, plist)
			}
		})
	}
}

// TestDarwinAdminTrustRestoreApply_RecordedUsesValidatedBytes checks that a
// recorded admin trust settings export is imported from the bytes read and
// validated during planning, through a private temporary copy, even when the
// backup's export is changed or removed after planning.
func TestDarwinAdminTrustRestoreApply_RecordedUsesValidatedBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, plist string)
	}{
		{"changed after planning", func(t *testing.T, plist string) {
			writeDarwinRestoreFixture(t, plist, darwinEmptyAdminTrustSettings)
		}},
		{"removed after planning", func(t *testing.T, plist string) {
			if err := os.Remove(plist); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := darwinRestoreFixtureBackup(t)
			plist := filepath.Join(ts, darwinAdminTrustBackupName)
			writeDarwinRestoreFixture(t, plist, darwinAdminTrustFixture)
			plan, err := planDarwinAdminTrustRestore(ts, filepath.Join(ts, "login.keychain"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if plan.state != darwinAdminTrustRecorded || string(plan.data) != darwinAdminTrustFixture {
				t.Fatalf("state=%d data=%q, want the recorded export bytes", plan.state, plan.data)
			}
			tc.mutate(t, plist)

			var dirMode, fileMode os.FileMode
			rec := &recordingAdminTrustImport{}
			err = plan.apply(func(path string) ([]byte, error) {
				if fi, err := os.Stat(filepath.Dir(path)); err == nil {
					dirMode = fi.Mode().Perm()
				}
				if fi, err := os.Stat(path); err == nil {
					fileMode = fi.Mode().Perm()
				}
				return rec.run(path)
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(rec.paths) != 1 {
				t.Fatalf("imports=%v, want one import", rec.paths)
			}
			if rec.contents[0] != darwinAdminTrustFixture {
				t.Fatalf("imported %q, want the bytes validated during planning", rec.contents[0])
			}
			got := rec.paths[0]
			if darwinRestoreRealPath(t, filepath.Dir(filepath.Dir(got))) == darwinRestoreRealPath(t, ts) || filepath.Base(got) != darwinAdminTrustBackupName {
				t.Fatalf("imported %s, want a copy outside the backup directory", got)
			}
			if !strings.HasPrefix(filepath.Base(filepath.Dir(got)), "trustprune-admin-trust-") {
				t.Fatalf("imported %s, want a copy in a trustprune-admin-trust-* temp directory", got)
			}
			if runtime.GOOS != "windows" && (dirMode != 0o700 || fileMode != 0o600) {
				t.Fatalf("temp dir mode %#o file mode %#o, want 0700 and 0600", dirMode, fileMode)
			}
			if _, err := os.Lstat(filepath.Dir(got)); !os.IsNotExist(err) {
				t.Fatalf("temporary directory %s was not removed: %v", filepath.Dir(got), err)
			}
		})
	}
}

func TestDarwinAdminTrustDeniedSudoDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		output string
		denied bool
	}{
		{"sudo: unable to execute /usr/bin/security: Permission denied", false},
		{"sudo: security: command not found", false},
		{"sudo: /authorization denied/security: command not found", false},
		{"Sorry, try again.", true},
		{"authorization denied", true},
		{"The authorization was canceled by the user.", true},
		{"sudo: a password is required", true},
		{"sudo: unable to execute /usr/bin/security: Permission denied" + "\n" + "Sorry, try again.", true},
	} {
		if got := darwinAdminTrustDenied([]byte(tc.output)); got != tc.denied {
			t.Errorf("darwinAdminTrustDenied(%q)=%v, want %v", tc.output, got, tc.denied)
		}
	}
}
