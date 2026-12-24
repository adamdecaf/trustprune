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

package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCreateWindowsVolume(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`C:\exports\bundle.pem`, "C:"},
		{`d:/root/usr`, "d:"},
		{`\\server\share\dir`, `\\server\share`},
		{"//server/share/dir", "//server/share"},
		{`\\server`, ""},
		{`\\server\`, ""},
		{"/tmp/root", ""},
		{"relative", ""},
		{"1:x", ""},
	} {
		if got, _ := createWindowsVolume(tc.in); got != tc.want {
			t.Errorf("createWindowsVolume(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCreatePathUnderDir_DifferentWindowsVolumes(t *testing.T) {
	for _, tc := range []struct {
		dir, p string
		want   bool
	}{
		{`D:\root\usr\share\ca-certificates`, `C:\exports\bundle.pem`, false},
		{`C:\exports`, `D:\root\bundle.pem`, false},
		{`D:\root\usr\share\ca-certificates`, `d:\root\usr\share\ca-certificates\mozilla\x.pem`, true},
		{`D:\root\usr\share\ca-certificates`, `D:\root\usr\share\ca-certificates`, false},
		{`D:\root\usr\share\ca-certificates`, `D:\root\usr\share\other.pem`, false},
	} {
		got, err := createPathUnderDir(tc.dir, tc.p)
		// Backslashes separate components only on Windows.
		if runtime.GOOS != "windows" && tc.want {
			if err != nil {
				t.Errorf("createPathUnderDir(%q, %q) error: %v", tc.dir, tc.p, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("createPathUnderDir(%q, %q) = %v, %v; want %v, nil", tc.dir, tc.p, got, err, tc.want)
		}
	}
}

func TestCreatePathUnderDir_NativePaths(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{filepath.Join(dir, "mozilla", "x.pem"), true},
		{dir, false},
		{filepath.Dir(dir), false},
		{filepath.Join(filepath.Dir(dir), "other.pem"), false},
	} {
		got, err := createPathUnderDir(dir, tc.p)
		if err != nil || got != tc.want {
			t.Errorf("createPathUnderDir(%q, %q) = %v, %v; want %v, nil", dir, tc.p, got, err, tc.want)
		}
	}
}

// With a root reached through an alias on another Windows volume, the
// alias comparison respells the CA source directory onto the root's
// volume. An unrelated output on the alias volume must still be written.
func TestCreateInRoot_AllowsUnrelatedOutputOnAnotherWindowsVolume(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("drive letters and directory junctions are Windows-specific")
	}
	root, alPath := debianGuardRoot(t, true)
	other := t.TempDir()
	if filepath.VolumeName(other) == filepath.VolumeName(root) {
		t.Skip("temporary directories are on one volume")
	}
	alias := filepath.Join(other, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Skipf("cannot create a directory link: %v", err)
	}
	out := filepath.Join(other, "exports", "bundle.pem")
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CreateInRoot("", alias, CreateOptions{AllowlistPath: alPath, Out: out}); err != nil {
		t.Errorf("create --root %s --out %s: %v", alias, out, err)
	}
	// A file inside the CA source directory is still refused.
	src := filepath.Join(other, "alias", "usr", "share", "ca-certificates", "mozilla", "export.pem")
	if err := CreateInRoot("", alias, CreateOptions{AllowlistPath: alPath, Out: src}); err == nil {
		t.Errorf("create --out %s inside the CA source directory succeeded, want refusal", src)
	}
}

func TestNormalizeExtendedWindowsPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`\\?\C:\root\certs`, `C:\root\certs`},
		{`//?/c:/root/certs`, `c:/root/certs`},
		{`\\?\UNC\srv\share\dir`, `\\srv\share\dir`},
		{`\\?\unc\srv\share\dir`, `\\srv\share\dir`},
		{`//?/UNC/srv/share/dir`, `//srv/share/dir`},
		{`\\?\Volume{0000}\dir`, `\\?\Volume{0000}\dir`},
		{`\\.\C:\dir`, `\\.\C:\dir`},
		{`\\?\C:`, `\\?\C:`},
		{`C:\root`, `C:\root`},
		{`\\srv\share`, `\\srv\share`},
		{"/tmp/root", "/tmp/root"},
	} {
		if got := normalizeExtendedWindowsPath(tc.in); got != tc.want {
			t.Errorf("normalizeExtendedWindowsPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCreateWindowsVolume_ExtendedAndDevicePaths(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		kind int
	}{
		{`\\?\C:\root`, "C:", createVolumeDrive},
		{`\\?\UNC\srvA\share1\dir`, `\\srvA\share1`, createVolumeUNC},
		{`\\srvB\share2\dir`, `\\srvB\share2`, createVolumeUNC},
		{`\\?\Volume{0000}\dir`, "", createVolumeNone},
		{`\\.\C:\dir`, "", createVolumeNone},
	} {
		got, kind := createWindowsVolume(tc.in)
		if got != tc.want || kind != tc.kind {
			t.Errorf("createWindowsVolume(%q) = %q, %d; want %q, %d", tc.in, got, kind, tc.want, tc.kind)
		}
	}
}

func TestCreatePathUnderDir_ExtendedWindowsPrefixes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dir, p   string
		want     bool
		separate bool // different volumes of the same kind: false, nil everywhere
	}{
		{name: "extended drive vs plain drive", dir: `C:\root\certs`, p: `\\?\C:\root\certs\x.pem`, want: true},
		{name: "extended UNC vs plain UNC", dir: `\\srv\share\certs`, p: `\\?\UNC\srv\share\certs\x.pem`, want: true},
		{name: "distinct extended UNC shares", dir: `\\?\UNC\srvA\share1\certs`, p: `\\?\UNC\srvB\share2\x.pem`, separate: true},
		{name: "distinct extended drives", dir: `\\?\D:\root\certs`, p: `\\?\C:\exports\x.pem`, separate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := createPathUnderDir(tc.dir, tc.p)
			if tc.separate {
				if err != nil || got {
					t.Errorf("createPathUnderDir(%q, %q) = %v, %v; want false, nil", tc.dir, tc.p, got, err)
				}
				return
			}
			// The spellings must normalize to the same volume.
			dv, dk := createWindowsVolume(tc.dir)
			pv, pk := createWindowsVolume(tc.p)
			if dk == createVolumeNone || dk != pk || !strings.EqualFold(dv, pv) {
				t.Errorf("volumes of %q and %q are not recognized as the same", tc.dir, tc.p)
			}
			// Backslashes separate components only on Windows, so elsewhere
			// require only that the result agrees with filepath.Rel on the
			// normalized paths.
			if runtime.GOOS != "windows" {
				rel, rerr := filepath.Rel(normalizeExtendedWindowsPath(tc.dir), normalizeExtendedWindowsPath(tc.p))
				wantRel := rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
				if err != nil || got != wantRel {
					t.Errorf("createPathUnderDir(%q, %q) = %v, %v; want %v from filepath.Rel", tc.dir, tc.p, got, err, wantRel)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("createPathUnderDir(%q, %q) = %v, %v; want %v, nil", tc.dir, tc.p, got, err, tc.want)
			}
		})
	}
}

// A drive letter and a UNC share, or an unrecognized device or volume GUID
// prefix, are not treated as proof that the paths are separate. The result
// is whatever filepath.Rel reports, including its error, so the guard stays
// fail-closed.
func TestCreatePathUnderDir_UnrecognizedVolumesStayFailClosed(t *testing.T) {
	for _, tc := range []struct{ dir, p string }{
		{`C:\root\certs`, `\\srv\share\certs\x.pem`},
		{`\\srv\share\certs`, `C:\exports\x.pem`},
		{`C:\root\certs`, `\\?\Volume{0000}\certs\x.pem`},
		{`\\?\Volume{0000}\certs`, `C:\root\certs\x.pem`},
		{`C:\root\certs`, `\\.\C:\root\certs\x.pem`},
	} {
		got, err := createPathUnderDir(tc.dir, tc.p)
		rel, rerr := filepath.Rel(normalizeExtendedWindowsPath(tc.dir), normalizeExtendedWindowsPath(tc.p))
		want := rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
		if (err != nil) != (rerr != nil) || got != want {
			t.Errorf("createPathUnderDir(%q, %q) = %v, %v; filepath.Rel = %q, %v", tc.dir, tc.p, got, err, rel, rerr)
		}
		if runtime.GOOS == "windows" && err == nil {
			t.Errorf("createPathUnderDir(%q, %q) = %v, nil; want the filepath.Rel error on Windows", tc.dir, tc.p, got)
		}
	}
}

func TestSameCreateEntryPath_ExtendedWindowsPrefix(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{`\\?\C:\root\etc\ssl\certs\ca-certificates.crt`, `C:\root\etc\ssl\certs\ca-certificates.crt`, true},
		{`\\?\UNC\srv\share\cacerts`, `\\srv\share\cacerts`, true},
		{`C:\root\a.crt`, `C:\root\a.crt`, true},
		{`C:\root\a.crt`, `C:\root\b.crt`, false},
		{`\\?\C:\root\a.crt`, `D:\root\a.crt`, false},
	} {
		if got := sameCreateEntryPath(tc.a, tc.b); got != tc.want {
			t.Errorf("sameCreateEntryPath(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
