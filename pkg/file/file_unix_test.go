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

//go:build darwin || linux || freebsd
// +build darwin linux freebsd

package file

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSudoCopyFile_MissingDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("payload\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Missing parent: must return an error without prompting for sudo.
	missingParent := filepath.Join(dir, "no-such-dir", "dst")
	if err := SudoCopyFile(src, missingParent); err == nil {
		t.Fatal("expected error when parent directory is missing")
	}

	// Missing dest, writable parent: creates the file.
	dst := filepath.Join(dir, "missing-dest")
	if err := SudoCopyFile(src, dst); err != nil {
		t.Fatalf("SudoCopyFile missing dest: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("payload\n")) {
		t.Fatalf("got %q", got)
	}
}
