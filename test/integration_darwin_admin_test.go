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

//go:build darwin
// +build darwin

package test

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // SHA-1 is the identifier macOS trust settings use
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// skipDarwinInteractiveOnHostedRunner skips the macOS platform tests that
// change user trust settings (add) or import admin trust settings (restore).
// GitHub-hosted macOS runners have no one to answer the GUI authorization
// prompt those security commands raise, so the commands wait until the test
// times out. A manual run on a Mac with a logged-in session can set
// TRUSTPRUNE_MACOS_INTERACTIVE=1 (together with INTEGRATION=1 and
// GITHUB_ACTIONS=true) to run them.
func skipDarwinInteractiveOnHostedRunner(t *testing.T) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") == "true" && os.Getenv("TRUSTPRUNE_MACOS_INTERACTIVE") == "" {
		t.Skip("skipping on GitHub-hosted macOS runners: this test needs an interactive authorization prompt; set TRUSTPRUNE_MACOS_INTERACTIVE=1 on a Mac with a logged-in session")
	}
}

// runDarwinBounded runs name with args and a timeout, so a security command
// waiting on an authorization prompt fails the test instead of hanging it.
func runDarwinBounded(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 3 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(out), fmt.Errorf("%s %s timed out after %s (likely a GUI authorization prompt): %w", name, strings.Join(args, " "), timeout, ctx.Err())
	}
	return string(out), err
}

func runTrustpruneBounded(t *testing.T, home string, timeout time.Duration, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, Trustprune().command, args...)
	cmd.Env = append(withoutHome(os.Environ()), "HOME="+home)
	cmd.WaitDelay = 3 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("trustprune %s timed out after %s: %v\noutput: %s\n%s", strings.Join(args, " "), timeout, err, strings.TrimSpace(string(out)), darwinProcessSnapshot())
	}
	if err != nil {
		t.Fatalf("trustprune %s failed: %v\noutput: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out))
}

// darwinAdminTrustExportBytes exports the admin trust settings and returns
// the file bytes, or nil when the admin domain has no trust settings.
func darwinAdminTrustExportBytes(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "admin.plist")
	out, err := runDarwinBounded(30*time.Second, "/usr/bin/security", "trust-settings-export", "-d", path)
	if err != nil {
		if strings.Contains(strings.ToLower(out), "no trust settings were found") {
			return nil
		}
		t.Fatalf("security trust-settings-export -d: %v: %s", err, strings.TrimSpace(out))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// darwinAdminTrustXML returns an admin trust settings export as XML, so a
// test can look for a certificate's SHA-1 fingerprint, which keys the
// trustList dictionary.
func darwinAdminTrustXML(t *testing.T, data []byte) string {
	t.Helper()
	if len(data) == 0 {
		return ""
	}
	path := filepath.Join(t.TempDir(), "admin.plist")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runDarwinBounded(30*time.Second, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", path)
	if err != nil {
		t.Fatalf("plutil -convert xml1: %v: %s", err, strings.TrimSpace(out))
	}
	return out
}

func darwinSHA1Hex(t *testing.T, certPath string) string {
	t.Helper()
	certs, err := certutil.FromFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certs in %s", len(certs), certPath)
	}
	sum := sha1.Sum(certs[0].Raw) //nolint:gosec // SHA-1 is the identifier macOS trust settings use
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// TestIntegration__DarwinAdminTrust exercises the real macOS platform store
// paths that GitHub-hosted runners can run without an authorization prompt:
// list, backup (including the admin trust settings export), reading admin
// trust entries seeded with sudo security add-trusted-cert -d, allowlist
// (sudo security add-trusted-cert -d -r deny), and restore --dry-run.
//
// It does not run add, which writes user trust settings for the login
// keychain, or restore, which imports admin trust settings with security
// trust-settings-import -d. Both wait on a GUI authorization prompt that
// nobody can answer on a hosted runner. TestIntegration__add and
// TestIntegration__AllowlistAndRemove cover those paths on a manual run.
func TestIntegration__DarwinAdminTrust(t *testing.T) {
	if !inCI() {
		t.Skip("not mutating non-CI macOS trust store")
	}
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("delaying darwin integration tests, since we're running all tests right now")
	}

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	const example = "../testdata/example.crt"

	certsBefore := len(darwinListJSON(t, home))
	if certsBefore <= 10 {
		t.Fatalf("expected more than 10 trusted platform certs, got %d", certsBefore)
	}

	// backup records the admin trust settings.
	backupBefore := runTrustpruneBounded(t, home, 60*time.Second, "backup")
	if backupBefore == "" {
		t.Fatal("backup printed an empty path")
	}
	assertDarwinBackupRecord(t, backupBefore, false)
	adminBefore := darwinAdminTrustExportBytes(t)

	// Seed a real admin trust entry the way the runner allows: as root, in
	// the admin domain (-d), in the System keychain.
	if out, err := runDarwinBounded(30*time.Second, "sudo", "-n", "/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", example); err != nil {
		t.Fatalf("seed admin trust entry: %v: %s\n%s", err, strings.TrimSpace(out), darwinProcessSnapshot())
	}
	sha1fp := darwinSHA1Hex(t, example)
	adminSeeded := darwinAdminTrustExportBytes(t)
	if bytes.Equal(adminSeeded, adminBefore) {
		t.Fatal("expected the seeded admin trust entry to change the admin trust settings export")
	}
	if xml := darwinAdminTrustXML(t, adminSeeded); !strings.Contains(strings.ToUpper(xml), sha1fp) {
		t.Fatalf("admin trust settings export does not name the seeded certificate %s:\n%s", sha1fp, xml)
	}

	// backup records the seeded admin trust entry.
	backupSeeded := runTrustpruneBounded(t, home, 60*time.Second, "backup")
	if backupSeeded == "" || backupSeeded == backupBefore {
		t.Fatalf("expected a distinct second backup path, got %q (first %q)", backupSeeded, backupBefore)
	}
	assertDarwinBackupRecord(t, backupSeeded, true)
	recorded, err := os.ReadFile(filepath.Join(backupSeeded, "admin-trust-settings.plist"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recorded, adminSeeded) {
		t.Fatal("backup admin-trust-settings.plist does not match the live admin trust settings export")
	}

	// restore --dry-run plans the admin trust settings import and changes nothing.
	dry := runTrustpruneBounded(t, home, 60*time.Second, "restore", "--backup", backupBefore, "--dry-run")
	t.Logf("restore --dry-run output: %s", dry)
	if after := darwinAdminTrustExportBytes(t); !bytes.Equal(after, adminSeeded) {
		t.Fatal("restore --dry-run changed the admin trust settings")
	}

	// allowlist marks system roots outside the allowlist as Never Trust in
	// the admin domain.
	runTrustpruneBounded(t, home, 120*time.Second, "allowlist", "--file", "../testdata/us-whitelist.yaml")
	certsAfter := len(darwinListJSON(t, home))
	if certsAfter >= certsBefore {
		t.Fatalf("allowlist did not reduce trusted platform certs: before=%d after=%d", certsBefore, certsAfter)
	}
	adminDenied := darwinAdminTrustExportBytes(t)
	if bytes.Equal(adminDenied, adminSeeded) {
		t.Fatal("expected allowlist to change admin trust settings")
	}
	if xml := darwinAdminTrustXML(t, adminDenied); !strings.Contains(xml, "kSecTrustSettingsResult") || !strings.Contains(xml, "Deny") {
		// Log rather than fail: the result key spelling is not part of the
		// contract this test checks, the changed export and list count are.
		t.Logf("admin trust settings after allowlist:\n%s", xml)
	}

	backupDenied := runTrustpruneBounded(t, home, 60*time.Second, "backup")
	assertDarwinBackupRecord(t, backupDenied, true)
	t.Logf("certsBefore=%d certsAfter=%d backups=%s,%s,%s", certsBefore, certsAfter, backupBefore, backupSeeded, backupDenied)

	// Report whether the other admin-domain security commands finish on this
	// runner. These only log; they do not decide the test result.
	for _, probe := range [][]string{
		{"sudo", "-n", "/usr/bin/security", "add-trusted-cert", "-d", "-r", "deny", "-k", "/Library/Keychains/System.keychain", example},
		{"sudo", "-n", "/usr/bin/security", "remove-trusted-cert", "-d", example},
	} {
		out, err := runDarwinBounded(20*time.Second, probe[0], probe[1:]...)
		status := "exit 0"
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				status = fmt.Sprintf("exit %d", ee.ExitCode())
			} else {
				status = err.Error()
			}
		}
		t.Logf("probe %s: %s: %s", strings.Join(probe, " "), status, strings.TrimSpace(out))
	}
}
