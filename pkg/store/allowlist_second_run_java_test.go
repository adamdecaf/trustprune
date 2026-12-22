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
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

// After a real Java allowlist run, a second plan (allowlist --check or
// --dry-run) removes nothing. Skipped when keytool is not installed.
func TestAllowlistSecondRunPlansNothing_Java(t *testing.T) {
	keytoolBin, err := exec.LookPath("keytool")
	if err != nil {
		t.Skip("keytool not on PATH")
	}
	// The store runs keytool under sudo, whose PATH may not include the
	// directory of the keytool found here. Point it at that JDK.
	if real, err := filepath.EvalSymlinks(keytoolBin); err == nil {
		orig := ktool
		ktool.javahome = filepath.Dir(filepath.Dir(real))
		t.Cleanup(func() { ktool = orig })
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	// The temp keystore belongs to the test user, so keytool runs directly.
	// Without this, a non-root user without sudo would fail on sudo -n.
	prevPrivilege := file.SavePrivilegeState()
	file.SetPrivilegeMode(false, true, "allowlist")
	t.Cleanup(func() { file.RestorePrivilegeState(prevPrivilege) })

	keystore := filepath.Join(t.TempDir(), "cacerts")
	refuseSystemKeystore(t, keystore)
	for alias, file := range map[string]string{"keep": "example.crt", "drop": "localcert.pem"} {
		cmd := exec.Command(keytoolBin, "-importcert", "-noprompt", "-alias", alias,
			"-file", filepath.Join("..", "..", "testdata", file),
			"-keystore", keystore, "-storepass", defaultKeystorePassword)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("keytool import %s: %v: %s", file, err, out)
		}
	}
	certs, err := certutil.FromFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil || len(certs) == 0 {
		t.Fatalf("example.crt: %v", err)
	}
	s, ok := JavaStoreAt(keystore).(Modifier)
	if !ok {
		t.Fatal("java store is not a Modifier")
	}
	assertSecondRunPlansNothing(t, s, allowlist.FromCertificates(certs[:1]), 1, nil)
}
