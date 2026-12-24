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
	"testing"
)

func TestCreateVolumeName(t *testing.T) {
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
		if got := createVolumeName(tc.in); got != tc.want {
			t.Errorf("createVolumeName(%q) = %q, want %q", tc.in, got, tc.want)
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
		{`\\server\share\ca-certificates`, `C:\exports\bundle.pem`, false},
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
