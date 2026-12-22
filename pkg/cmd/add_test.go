// Copyright 2018 Adam Shannon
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
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

// recordingModifier counts Add calls and never touches a real store.
type recordingModifier struct {
	adds int
}

func (m *recordingModifier) Add([]*x509.Certificate) error {
	m.adds++
	return nil
}

func (m *recordingModifier) Remove(allowlist.Allowlist) error { return nil }

func TestAddCertsMissingFileReturnsError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	mod := &recordingModifier{}
	err := addCerts(mod, missing)
	if err == nil {
		t.Fatal("missing cert file returned nil")
	}
	if !os.IsNotExist(err) {
		t.Fatalf("got %v", err)
	}
	if mod.adds != 0 {
		t.Fatalf("Add called %d times", mod.adds)
	}
}
