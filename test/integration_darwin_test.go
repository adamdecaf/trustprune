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

//go:build darwin
// +build darwin

package test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestIntegration__date(t *testing.T) {
	t.Parallel()

	cmd := Command("date", "-u", "-r", "0").Trim()
	cmd.EqualT(t, "Thu Jan  1 00:00:00 UTC 1970")

	ans := `Command:
  date -u -r 0
Output:
  Thu Jan  1 00:00:00 UTC 1970`
	if cmd.String() != ans {
		t.Errorf("cmd.String() = %q", cmd.String())
	}
}

func TestIntegration__unknown(t *testing.T) {
	t.Parallel()

	cmd := Trustprune("other").Trim()
	cmd.FailedT(t)
}

func TestIntegration__listFromFile(t *testing.T) {
	t.Parallel()

	cmd := Trustprune("list", "--file", "../testdata/lots.crt", "--count").Trim()
	cmd.CmpIntF(t, func(i int) bool { return i == 5 })
}

func TestIntegration__add(t *testing.T) {
	skipDarwinInteractiveOnHostedRunner(t)
	if !inCI() {
		t.Skip("not mutating non-CI login keychain")
	}
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("delaying darwin integration tests, since we're running all tests right now")
	}

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}

	where := "../testdata/example.crt"
	certs, err := certutil.FromFile(where)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certs", len(certs))
	}
	fp := certutil.GetHexSHA256Fingerprint(*certs[0])

	if containsFP(darwinListJSON(t, home), fp) {
		name := certutil.StringifyPKIXName(certs[0].Subject)
		t.Fatalf("cert already in store: %s", name)
	}

	// Run under sudo -n with a bounded timeout so headless macOS runners do
	// not block forever on a GUI SecurityAgent prompt.
	bin := Trustprune().command
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "sudo", "-n", "env", "HOME="+home, bin, "add", "--file", where)
	c.WaitDelay = 3 * time.Second
	out, err := c.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("sudo trustprune add timed out after 45s (likely a GUI authorization prompt): %v\noutput: %s\n%s", err, strings.TrimSpace(string(out)), darwinProcessSnapshot())
	}
	if err != nil {
		t.Fatalf("sudo trustprune add failed: %v\noutput: %s", err, strings.TrimSpace(string(out)))
	}

	if !containsFP(darwinListJSON(t, home), fp) {
		t.Errorf("didn't find added cert, fp=%q", fp)
	}
}

func TestIntegration__AllowlistAndRemove(t *testing.T) {
	skipDarwinInteractiveOnHostedRunner(t)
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

	certsBefore := len(darwinListJSON(t, home))
	if certsBefore <= 10 {
		t.Fatalf("expected more than 10 trusted platform certs, got %d", certsBefore)
	}
	trustBefore, err := darwinSystemTrustSnapshot()
	if err != nil {
		t.Fatalf("snapshot system trust settings: %v", err)
	}

	// Take a backup of the pre-allowlist state.
	cmd := TrustpruneHome(home, "backup").Trim()
	cmd.SuccessT(t)
	backupBefore := cmd.output
	if backupBefore == "" || strings.Contains(backupBefore, "Backup completed successfully") {
		t.Fatalf("unexpected backup output %q", backupBefore)
	}
	assertDarwinBackupRecord(t, backupBefore, false)

	// Allowlist writes Never Trust entries to admin trust settings.
	cmd = TrustpruneHome(home, "allowlist", "--file", "../testdata/us-whitelist.yaml")
	cmd.SuccessT(t)

	certsAfter := len(darwinListJSON(t, home))
	if certsBefore <= certsAfter {
		t.Fatalf("certsBefore=%d, certsAfter=%d", certsBefore, certsAfter)
	}
	trustAfterAllowlist, err := darwinSystemTrustSnapshot()
	if err != nil {
		t.Fatalf("snapshot system trust settings after allowlist: %v", err)
	}
	if trustAfterAllowlist == trustBefore {
		t.Fatal("expected allowlist to change admin trust settings")
	}

	// Take a second backup now that real admin trust settings exist, and
	// verify it recorded a non-empty admin-trust-settings.plist.
	cmd = TrustpruneHome(home, "backup").Trim()
	cmd.SuccessT(t)
	backupDenied := cmd.output
	if backupDenied == "" || backupDenied == backupBefore {
		t.Fatalf("expected distinct second backup path, got %q (first %q)", backupDenied, backupBefore)
	}
	assertDarwinBackupRecord(t, backupDenied, true)

	t.Logf("backupBefore=%s backupDenied=%s certsBefore=%d certsAfter=%d", backupBefore, backupDenied, certsBefore, certsAfter)
	entries, _ := os.ReadDir(backupBefore)
	for _, e := range entries {
		t.Logf("backupBefore entry: %s", e.Name())
	}
	loginEntries, _ := os.ReadDir(filepath.Join(backupBefore, "login.keychain"))
	t.Logf("backupBefore login.keychain entries: %d", len(loginEntries))

	// Restore the pre-allowlist backup explicitly (--backup), verifying real
	// admin trust settings import restores the original state.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rcmd := exec.CommandContext(ctx, Trustprune().command, "restore", "--backup", backupBefore)
	rcmd.Env = append(os.Environ(), "HOME="+home, "DEBUG=1")
	rcmd.WaitDelay = 3 * time.Second
	rout, rerr := rcmd.CombinedOutput()
	t.Logf("restore backupBefore err=%v out=%q", rerr, strings.TrimSpace(string(rout)))
	if rerr != nil {
		t.Fatalf("restore --backup %s failed: %v\noutput: %s\n%s", backupBefore, rerr, strings.TrimSpace(string(rout)), darwinProcessSnapshot())
	}

	certsAfterRestore := len(darwinListJSON(t, home))
	if certsBefore != certsAfterRestore {
		t.Fatalf("certsBefore=%d, certsAfter=%d, certsAfterRestore=%d", certsBefore, certsAfter, certsAfterRestore)
	}
	trustAfterRestore, err := darwinSystemTrustSnapshot()
	if err != nil {
		t.Fatalf("snapshot system trust settings after restore: %v", err)
	}
	if trustAfterRestore != trustBefore {
		t.Fatal("admin trust settings after restoring initial backup do not match pre-allowlist snapshot")
	}

	// Plain restore picks the newest backup (backupDenied) and re-imports the
	// recorded non-empty admin-trust-settings.plist.
	cmd = TrustpruneHome(home, "restore").Trim()
	if cmd.output != "" {
		t.Errorf("restore latest output %q", cmd.output)
	}
	cmd.SuccessT(t)

	certsAfterReimport := len(darwinListJSON(t, home))
	if certsAfterReimport != certsAfter {
		t.Fatalf("re-importing admin-trust-settings.plist: got %d certs, want %d", certsAfterReimport, certsAfter)
	}
	trustAfterReimport, err := darwinSystemTrustSnapshot()
	if err != nil {
		t.Fatalf("snapshot system trust settings after re-import: %v", err)
	}
	if trustAfterReimport != trustAfterAllowlist {
		t.Fatal("admin trust settings after re-importing backupDenied do not match post-allowlist snapshot")
	}

	// Restore back to backupBefore.
	cmd = TrustpruneHome(home, "restore", "--backup", backupBefore).Trim()
	if cmd.output != "" {
		t.Errorf("final restore output %q", cmd.output)
	}
	cmd.SuccessT(t)

	certsFinal := len(darwinListJSON(t, home))
	if certsFinal != certsBefore {
		t.Fatalf("final cert count=%d, want %d", certsFinal, certsBefore)
	}
	trustFinal, err := darwinSystemTrustSnapshot()
	if err != nil {
		t.Fatalf("snapshot system trust settings after final restore: %v", err)
	}
	if trustFinal != trustBefore {
		t.Fatal("admin trust settings after final restore do not match pre-allowlist snapshot")
	}
}

// TestIntegration__DarwinAppStores exercises the real macOS application stores
// available on CI runners: --app ssl (/etc/ssl/cert.pem), --app java (real
// cacerts), and --app chrome (read-only Chrome Root Store).
func TestIntegration__DarwinAppStores(t *testing.T) {
	if !inCI() {
		t.Skip("not mutating non-CI macOS stores")
	}
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("delaying darwin integration tests, since we're running all tests right now")
	}

	home := t.TempDir()

	t.Run("ssl", func(t *testing.T) {
		before := darwinCountCmd(t, home, "list", "--app", "ssl", "--count")
		if before <= 10 {
			t.Fatalf("expected more than 10 certs in --app ssl, got %d", before)
		}

		bck := TrustpruneHome(home, "backup", "--app", "ssl").Trim()
		bck.SuccessT(t)
		if bck.output == "" {
			t.Fatal("backup --app ssl printed empty path")
		}

		TrustpruneHome(home, "allowlist", "--app", "ssl", "--file", "../testdata/us-whitelist.yaml").SuccessT(t)
		after := darwinCountCmd(t, home, "list", "--app", "ssl", "--count")
		if after >= before {
			t.Fatalf("allowlist --app ssl did not reduce count: before=%d after=%d", before, after)
		}

		TrustpruneHome(home, "restore", "--app", "ssl").SuccessT(t)
		restored := darwinCountCmd(t, home, "list", "--app", "ssl", "--count")
		if restored != before {
			t.Fatalf("restore --app ssl: got %d, want %d", restored, before)
		}

		TrustpruneHome(home, "add", "--app", "ssl", "--file", "../testdata/example.crt").SuccessT(t)
		added := darwinCountCmd(t, home, "list", "--app", "ssl", "--count")
		if added != before+1 {
			t.Fatalf("add --app ssl: got %d, want %d", added, before+1)
		}

		TrustpruneHome(home, "restore", "--app", "ssl").SuccessT(t)
	})

	t.Run("java", func(t *testing.T) {
		before := darwinCountCmd(t, home, "list", "--app", "java", "--count")
		if before <= 10 {
			t.Fatalf("expected more than 10 certs in --app java, got %d", before)
		}

		bck := TrustpruneHome(home, "backup", "--app", "java").Trim()
		bck.SuccessT(t)
		if bck.output == "" {
			t.Fatal("backup --app java printed empty path")
		}

		TrustpruneHome(home, "allowlist", "--app", "java", "--file", "../testdata/us-whitelist.yaml").SuccessT(t)
		after := darwinCountCmd(t, home, "list", "--app", "java", "--count")
		if after >= before {
			t.Fatalf("allowlist --app java did not reduce count: before=%d after=%d", before, after)
		}

		TrustpruneHome(home, "restore", "--app", "java").SuccessT(t)
		restored := darwinCountCmd(t, home, "list", "--app", "java", "--count")
		if restored != before {
			t.Fatalf("restore --app java: got %d, want %d", restored, before)
		}

		TrustpruneHome(home, "add", "--app", "java", "--file", "../testdata/example.crt").SuccessT(t)
		added := darwinCountCmd(t, home, "list", "--app", "java", "--count")
		if added != before+1 {
			t.Fatalf("add --app java: got %d, want %d", added, before+1)
		}

		TrustpruneHome(home, "restore", "--app", "java").SuccessT(t)
	})

	t.Run("chrome", func(t *testing.T) {
		count := darwinCountCmd(t, home, "list", "--app", "chrome", "--count")
		if count <= 50 {
			t.Fatalf("expected more than 50 certs in --app chrome, got %d", count)
		}
		TrustpruneHome(home, "backup", "--app", "chrome").FailedT(t)
	})
}

func assertDarwinBackupRecord(t *testing.T, backupDir string, requirePlist bool) {
	t.Helper()
	loginInfo, err := os.Stat(filepath.Join(backupDir, "login.keychain"))
	if err != nil || !loginInfo.IsDir() {
		t.Fatalf("backup %s missing login.keychain directory (err=%v)", backupDir, err)
	}
	plistInfo, plistErr := os.Stat(filepath.Join(backupDir, "admin-trust-settings.plist"))
	_, absentErr := os.Stat(filepath.Join(backupDir, "admin-trust-settings.absent"))
	hasPlist := plistErr == nil
	hasAbsent := absentErr == nil
	if hasPlist == hasAbsent {
		t.Fatalf("backup %s must have exactly one of admin-trust-settings.plist (err=%v) or admin-trust-settings.absent (err=%v)", backupDir, plistErr, absentErr)
	}
	if requirePlist && !hasPlist {
		t.Fatalf("backup %s expected admin-trust-settings.plist, found admin-trust-settings.absent", backupDir)
	}
	if hasPlist && plistInfo.Size() == 0 {
		t.Fatalf("backup %s has empty admin-trust-settings.plist", backupDir)
	}
}

type darwinListCert struct {
	Fingerprint string `json:"sha256_fingerprint"`
}

func darwinListJSON(t *testing.T, home string) []darwinListCert {
	t.Helper()
	cmd := TrustpruneHome(home, "list", "--format", "json").Trim()
	cmd.SuccessT(t)
	var certs []darwinListCert
	if err := json.Unmarshal([]byte(cmd.output), &certs); err != nil {
		t.Fatalf("parse list --format json: %v\noutput: %s", err, cmd.output)
	}
	return certs
}

func containsFP(certs []darwinListCert, fp string) bool {
	for _, c := range certs {
		if strings.EqualFold(c.Fingerprint, fp) {
			return true
		}
	}
	return false
}

func darwinCountCmd(t *testing.T, home string, args ...string) int {
	t.Helper()
	cmd := TrustpruneHome(home, args...).Trim()
	cmd.SuccessT(t)
	n, err := strconv.Atoi(cmd.output)
	if err != nil {
		t.Fatalf("parse count %q from %v: %v", cmd.output, args, err)
	}
	return n
}

func darwinSystemTrustSnapshot() (string, error) {
	dir, err := os.MkdirTemp("", "trustprune-darwin-trust")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)

	var b strings.Builder
	for _, d := range []struct{ name, flag string }{{"admin", "-d"}, {"system", "-s"}} {
		path := filepath.Join(dir, d.name+".plist")
		out, err := exec.Command("/usr/bin/security", "trust-settings-export", d.flag, path).CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "No Trust Settings were found") {
				b.WriteString(d.name + ":<none>\n")
				continue
			}
			return "", fmt.Errorf("security trust-settings-export %s: %w: %s", d.name, err, strings.TrimSpace(string(out)))
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		b.WriteString(d.name + ":\n")
		b.Write(data)
	}
	return b.String(), nil
}

func darwinProcessSnapshot() string {
	out, err := exec.Command("ps", "-axo", "pid,ppid,stat,command").CombinedOutput()
	if err != nil {
		return fmt.Sprintf("ps failed: %v", err)
	}
	var kept []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "security") || strings.Contains(line, "SecurityAgent") || strings.Contains(line, "trustprune") || strings.Contains(line, "sudo") {
			kept = append(kept, line)
		}
	}
	return "processes:\n" + strings.Join(kept, "\n")
}
