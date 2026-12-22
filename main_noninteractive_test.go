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

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/file"
)

// TestNonInteractiveFailsFast puts a fake sudo first on PATH. It blocks for
// 30 seconds unless it gets -n, like sudo waiting for a password. With no TTY
// on stdin, allowlist, restore and add must exit 1 within 2 seconds in
// non-interactive mode and with --no-escalate. Where the store is not
// writable the command fails before sudo, which is also a fast exit 1.
func TestNonInteractiveFailsFast(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no sudo on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root: nothing escalates")
	}
	bin := cliBinary(t)
	fakeDir := t.TempDir()
	// The fake sudo records each invocation and its arguments.
	script := "#!/bin/sh\necho \"$*\" >> \"$SUDO_LOG\"\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-n\" ]; then echo 'sudo: a password is required' >&2; exit 1; fi\ndone\nsleep 30\n"
	if err := os.WriteFile(filepath.Join(fakeDir, "sudo"), []byte(script), 0o755); err != nil { //nolint:gosec // G306: the fake sudo must be executable
		t.Fatal(err)
	}
	cert := filepath.Join(t.TempDir(), "allowlist.yaml")
	if err := os.WriteFile(cert, []byte("fingerprints:\n  - \"0000000000000000000000000000000000000000000000000000000000000000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// add needs a certificate, not an allowlist. Use a copy of a system root.
	pemCert := filepath.Join(t.TempDir(), "cert.pem")
	roots, _ := filepath.Glob("/etc/ssl/certs/*.pem")
	if len(roots) == 0 {
		t.Skip("no PEM root under /etc/ssl/certs to add")
	}
	data, err := os.ReadFile(roots[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pemCert, data, 0o600); err != nil {
		t.Fatal(err)
	}

	modes := []struct {
		name string
		args []string
		env  string
	}{
		{"flag", []string{"--non-interactive"}, ""},
		{"env", nil, "1"},
		{"no-escalate", []string{"--no-escalate"}, ""},
	}
	commands := [][]string{
		{"allowlist", "--file", cert},
		{"restore"},
		{"add", "--file", pemCert},
	}
	for _, mode := range modes {
		for _, command := range commands {
			t.Run(mode.name+"/"+command[0], func(t *testing.T) {
				home := t.TempDir()
				sudoLog := filepath.Join(t.TempDir(), "sudo.log")
				args := append(append([]string{}, mode.args...), command...)
				cmd := exec.Command(bin, args...)
				cmd.Stdin = nil
				cmd.Env = append(os.Environ(),
					"HOME="+home,
					"PATH="+fakeDir+string(os.PathListSeparator)+os.Getenv("PATH"),
					"TRUSTPRUNE_NONINTERACTIVE="+mode.env,
					"SUDO_LOG="+sudoLog,
				)
				start := time.Now()
				out, err := cmd.CombinedOutput()
				elapsed := time.Since(start)
				if elapsed > 2*time.Second {
					t.Fatalf("took %s, want under 2s; output:\n%s", elapsed, out)
				}
				var ee *exec.ExitError
				ok := errors.As(err, &ee)

				if !ok || ee.ExitCode() != 1 {
					t.Fatalf("err=%v, want exit 1; output:\n%s", err, out)
				}
				if !strings.Contains(string(out), "ERROR:") {
					t.Errorf("output has no ERROR line:\n%s", out)
				}
				calls, _ := os.ReadFile(sudoLog) //nolint:gosec // G304: path is inside the test temp dir
				switch mode.name {
				case "no-escalate":
					if len(calls) != 0 {
						t.Errorf("--no-escalate ran sudo: %q", calls)
					}
				default:
					// Where the store is not writable the command fails before
					// sudo. When sudo did run, it must have been given -n.
					for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
						if line != "" && !strings.HasPrefix(line, "-n ") {
							t.Errorf("sudo ran without -n: %q", line)
						}
					}
				}
				if len(calls) != 0 {
					t.Logf("sudo calls:\n%s", calls)
				}
			})
		}
	}
}

// TestPrivilegeFailureKeepsCLIErrorContract checks that an unattended failure
// whose cause is a command exit keeps exit 1 and the ERROR: prefix, even when
// the command exits with a status other than 1.
func TestPrivilegeFailureKeepsCLIErrorContract(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	cause := exec.Command("sh", "-c", "exit 3").Run()
	if cause == nil {
		t.Fatal("expected the command to fail")
	}
	file.SetPrivilegeMode(true, false, "add")
	t.Cleanup(func() { file.SetPrivilegeMode(false, false, "") })
	err := file.PrivilegeFailure("add: /etc/ssl/certs", true, cause, "refresh failed")

	var stderr bytes.Buffer
	code := finishRun(&bytes.Buffer{}, &stderr, fmt.Errorf("error updating trust status: %w", err))
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.HasPrefix(stderr.String(), "ERROR: ") {
		t.Errorf("stderr = %q, want an ERROR: prefix", stderr.String())
	}
}
