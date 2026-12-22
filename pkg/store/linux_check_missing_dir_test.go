//go:build linux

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
	"path/filepath"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

// A missing or unreadable CA directory is an error for Remove (which
// --check and --dry-run run as a plan), not an empty plan. An empty but
// readable directory still plans nothing.
func TestLinuxRemove_MissingCADirIsAnError(t *testing.T) {
	s := linuxTestStore(t)
	al := allowlist.FromCertificates(nil)

	missing := s
	missing.ca.dir = filepath.Join(t.TempDir(), "does-not-exist")
	if err := missing.Remove(al); err == nil {
		t.Fatal("missing CA directory: want an error")
	}

	empty := s
	empty.ca.dir = t.TempDir()
	SetDryRun(true)
	t.Cleanup(func() { SetDryRun(false) })
	if err := empty.Remove(al); err != nil {
		t.Fatalf("empty readable CA directory: %v", err)
	}

	none := s
	none.ca.dir = ""
	if err := none.Remove(al); err == nil {
		t.Fatal("no CA directory: want an error")
	}
}
