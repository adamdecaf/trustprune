// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package store

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDiscoverDirectorySymlinkAliasDirectFirst(t *testing.T) {
	dir := t.TempDir()
	discoverWrite(t, dir, "a/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "a", filepath.Join(dir, "z"))
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasSuffix(got[0].Path, "/a/cacert.pem") {
		t.Fatalf("got %+v, want a/cacert.pem", got)
	}
	if len(got[0].Aliases) != 1 || !strings.HasSuffix(got[0].Aliases[0], "/z/cacert.pem") {
		t.Fatalf("aliases = %v, want z/cacert.pem", got[0].Aliases)
	}
}

func TestDiscoverDirectorySymlinkAliasNested(t *testing.T) {
	root := t.TempDir()
	discoverWrite(t, root, "a/sub/cacert.pem", discoverRead(t, "lots.crt"))
	discoverSymlink(t, "/a", filepath.Join(root, "z"))
	got, err := DiscoverStores(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/a/sub/cacert.pem" {
		t.Fatalf("got %+v, want /a/sub/cacert.pem", got)
	}
	if len(got[0].Aliases) != 1 || got[0].Aliases[0] != "/z/sub/cacert.pem" {
		t.Fatalf("aliases = %v, want /z/sub/cacert.pem", got[0].Aliases)
	}
}

func TestDiscoverUnreadableRequestedFileAnyNameOrSize(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits are not enforced")
	}
	dir := t.TempDir()
	bundle := discoverRead(t, "lots.crt")
	cases := map[string][]byte{
		"notes.txt":  bundle,
		"cacert.pem": bundle,
	}
	for name, data := range cases {
		p := discoverWrite(t, dir, name, data)
		if name == "cacert.pem" {
			if err := os.Truncate(p, discoverMaxFileSize+1); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		_, err := DiscoverStores(DiscoverOptions{Path: p})
		_ = os.Chmod(p, 0o644)
		if err == nil {
			t.Errorf("unreadable requested file %s: want error", name)
		}
	}
	// Readable files with an unrecognized name or over the size limit are
	// simply not stores.
	ok := discoverWrite(t, dir, "readable.txt", bundle)
	if got, err := DiscoverStores(DiscoverOptions{Path: ok}); err != nil || len(got) != 0 {
		t.Errorf("readable unrecognized file: got %+v, err %v", got, err)
	}
	// An unreadable unrecognized file found during a walk is skipped.
	walk := t.TempDir()
	discoverWrite(t, walk, "cacert.pem", bundle)
	bad := discoverWrite(t, walk, "secret.txt", bundle)
	if err := os.Chmod(bad, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(bad, 0o644) })
	if got, err := DiscoverStores(DiscoverOptions{Path: walk}); err != nil || len(got) != 1 {
		t.Errorf("walk with unreadable other file: got %+v, err %v", got, err)
	}
}

func TestDiscoverFIFOIsNotOpened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no mkfifo")
	}
	dir := t.TempDir()
	discoverWrite(t, dir, "cacert.pem", discoverRead(t, "lots.crt"))
	if err := mkfifoForTest(filepath.Join(dir, "pipe-cacert.pem")); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	got, err := DiscoverStores(DiscoverOptions{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %+v, want only cacert.pem", got)
	}
}
