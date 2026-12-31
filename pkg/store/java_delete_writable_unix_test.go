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

//go:build unix

package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/file"
)

func TestJavaAllowlistEscalatesOnlyForUnwritableKeystore(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root does not escalate and can write read-only files")
	}
	keytoolBin, err := exec.LookPath("keytool")
	if err != nil {
		t.Skip("keytool is not available")
	}

	cases := []struct {
		name       string
		symlink    bool
		readOnly   bool
		sudoAllow  bool
		noEscalate bool
		wantSudo   bool
		wantErr    bool
	}{
		{name: "writable"},
		{name: "writable symlink", symlink: true},
		{name: "writable read-only directory"},
		{name: "read-only", readOnly: true, wantSudo: true, wantErr: true},
		{name: "read-only symlink", symlink: true, readOnly: true, wantSudo: true, wantErr: true},
		{name: "read-only elevated", symlink: true, readOnly: true, sudoAllow: true, wantSudo: true},
		{name: "writable no escalation", noEscalate: true},
		{name: "read-only no escalation", readOnly: true, noEscalate: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			home := filepath.Join(dir, "home")
			targetDir := filepath.Join(dir, "target")
			linkDir := filepath.Join(dir, "links")
			for _, d := range []string{home, targetDir, linkDir} {
				if err := os.Mkdir(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("TRUSTPRUNE_JAVA_STOREPASS", "")
			orig := ktool
			origSudo := keytoolSudoPath
			origTimeout := findTimeoutBin
			priv := file.SavePrivilegeState()
			t.Cleanup(func() {
				_ = os.Chmod(targetDir, 0o750)
				_ = os.Chmod(linkDir, 0o750)
				ktool = orig
				keytoolSudoPath = origSudo
				findTimeoutBin = origTimeout
				file.RestorePrivilegeState(priv)
			})
			ktool = keytool{}
			findTimeoutBin = func() string { return "" }
			file.SetPrivilegeMode(false, tc.noEscalate, "allowlist")

			ks := filepath.Join(targetDir, "cacerts")
			var keep string
			for i, name := range []string{"localcert.pem", "example.crt"} {
				data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name)) // #nosec G304 -- repository test fixture
				if err != nil {
					t.Fatal(err)
				}
				block, _ := pem.Decode(data)
				if block == nil {
					t.Fatalf("no certificate in %s", name)
				}
				pemPath := filepath.Join(dir, []string{"one.pem", "two.pem"}[i])
				if err := os.WriteFile(pemPath, pem.EncodeToMemory(block), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(keytoolBin, "-importcert", "-keystore", ks, "-file", pemPath, "-alias", []string{"one", "two"}[i], "-storepass", "changeit", "-noprompt") // #nosec G204 -- test keytool with temporary files
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("create keystore: %v: %s", err, out)
				}
				if i == 0 {
					sum := sha256.Sum256(block.Bytes)
					keep = hex.EncodeToString(sum[:])
				}
			}
			if err := os.Chmod(ks, 0o640); err != nil {
				t.Fatal(err)
			}
			if tc.readOnly {
				if err := os.Chmod(ks, 0o440); err != nil {
					t.Fatal(err)
				}
			}
			used := ks
			if tc.symlink {
				used = filepath.Join(linkDir, "cacerts")
				if err := os.Symlink("../target/cacerts", used); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "writable read-only directory" {
				if err := os.Chmod(targetDir, 0o550); err != nil {
					t.Fatal(err)
				}
			}

			logPath := filepath.Join(dir, "sudo.log")
			t.Setenv("MOCK_SUDO_LOG", logPath)
			t.Setenv("MOCK_KEYSTORE", ks)
			action := "echo 'sudo: a password is required' >&2\nexit 99\n"
			if tc.sudoAllow {
				action = `chmod 640 "$MOCK_KEYSTORE" || exit 98
while [ $# -gt 0 ]; do
  case "$1" in
    -n|--preserve-env=*) shift ;;
    *) break ;;
  esac
done
"$@"
status=$?
chmod 440 "$MOCK_KEYSTORE"
exit "$status"
`
			}
			sudo := filepath.Join(dir, "sudo")
			script := `#!/bin/sh
printf 'called\n' >> "$MOCK_SUDO_LOG"
printf '%s\n' "$@" >> "$MOCK_SUDO_LOG"
` + action
			if err := os.WriteFile(sudo, []byte(script), 0o755); err != nil { // #nosec G306 -- executable test mock
				t.Fatal(err)
			}
			keytoolSudoPath = sudo

			before, err := os.ReadFile(ks) // #nosec G304 -- test temp file
			if err != nil {
				t.Fatal(err)
			}
			beforeInfo, err := os.Stat(ks)
			if err != nil {
				t.Fatal(err)
			}

			js := javaStore{keystoreOverride: used}
			err = js.Remove(allowlist.Allowlist{Fingerprints: []string{keep}})
			if tc.wantErr {
				if err == nil {
					t.Fatal("allowlist succeeded, want an error")
				}
				if tc.wantSudo && !strings.Contains(err.Error(), "keytool ran with sudo") {
					t.Errorf("error does not name sudo: %v", err)
				}
				if !tc.wantSudo && strings.Contains(err.Error(), "sudo") {
					t.Errorf("direct error mentions sudo: %v", err)
				}
			} else if err != nil {
				t.Fatalf("allowlist: %v", err)
			}

			calls, readErr := os.ReadFile(logPath) // #nosec G304 -- test temp file
			if readErr != nil && !os.IsNotExist(readErr) {
				t.Fatal(readErr)
			}
			if usedSudo := len(calls) > 0; usedSudo != tc.wantSudo {
				t.Errorf("sudo called=%v, want %v; log=%q", usedSudo, tc.wantSudo, calls)
			}
			if tc.wantSudo && (!strings.Contains(string(calls), "-delete\n") || !strings.Contains(string(calls), used+"\n")) {
				t.Errorf("unexpected sudo arguments: %q", calls)
			}

			after, err := os.ReadFile(ks) // #nosec G304 -- test temp file
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantErr {
				if !bytes.Equal(before, after) {
					t.Error("failed allowlist changed the keystore")
				}
			} else {
				certs, err := js.List(nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(certs) != 1 {
					t.Errorf("keystore has %d certificates, want 1", len(certs))
				}
			}

			afterInfo, err := os.Stat(ks)
			if err != nil {
				t.Fatal(err)
			}
			if beforeInfo.Mode() != afterInfo.Mode() {
				t.Errorf("mode changed from %v to %v", beforeInfo.Mode(), afterInfo.Mode())
			}
			bs, bok := beforeInfo.Sys().(*syscall.Stat_t)
			as, aok := afterInfo.Sys().(*syscall.Stat_t)
			if !bok || !aok {
				t.Fatal("cannot read keystore ownership")
			}
			if bs.Uid != as.Uid || bs.Gid != as.Gid {
				t.Errorf("owner changed from %d:%d to %d:%d", bs.Uid, bs.Gid, as.Uid, as.Gid)
			}
			if tc.symlink {
				link, err := os.Readlink(used)
				if err != nil || link != "../target/cacerts" {
					t.Errorf("symlink=%q err=%v", link, err)
				}
			}
		})
	}
}
