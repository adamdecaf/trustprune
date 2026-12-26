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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

var (
	// used to serialize _add and allowlist/restore tests
	// _add goes first, followed by allowlist/restore test,
	// but this serializes access
	darwinKeychainWG = sync.WaitGroup{}
)

func init() {
	darwinKeychainWG.Add(1)
}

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
	t.Parallel()

	// Signal only after every cleanup registered below has run. Cleanups run
	// in reverse order, so this one runs last, including on skip and failure.
	t.Cleanup(darwinKeychainWG.Done)

	if !inCI() {
		t.Skip("not mutating non-CI login keychain")
	}
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("delaying darwin integration tests, since we're running all tests right now")
	}
	home := darwinTempHome(t)

	where := "../testdata/example.crt"
	certs, err := certutil.FromFile(where)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certs", len(certs))
	}
	fp := certutil.GetHexSHA256Fingerprint(*certs[0])

	// Verify the cert isn't listed already. The temp keychain is new, so a
	// match here would come from the system keychains.
	if containsFP(darwinListJSON(t, home), fp) {
		name := certutil.StringifyPKIXName(certs[0].Subject)
		t.Fatalf("cert already in our store, please remove, %s", name)
	}

	// add cert and verify
	TrustpruneHome(home, "add", "--file", where).SuccessT(t)
	if !containsFP(darwinListJSON(t, home), fp) {
		t.Errorf("didn't find added cert, fp=%q", fp)
	}
}

// Don't run this test byitself, there's a .Wait()
// instead call `go test ... -run TestIntegration__`
func TestIntegration__AllowlistAndRemove(t *testing.T) {
	t.Parallel()

	// wait until _add test finishes, so we don't clobber the keychain
	darwinKeychainWG.Wait()

	// only run if we're on CI
	if !inCI() {
		t.Skip("not mutating non-CI login keychain")
	}
	if os.Getenv("INTEGRATION") == "" {
		t.Skip("delaying darwin integration tests, since we're running all tests right now")
	}
	t.Helper()
	home := darwinTempHome(t)

	// get cert count
	certsBefore := len(darwinListJSON(t, home))

	// verify we can load our test site
	if err := loadTestSite(t); online(t) && err != nil {
		t.Fatalf("expected to be able to load our test site, err=%v", err)
	}

	// take a backup
	cmd := TrustpruneHome(home, "backup").Trim()
	if cmd.output == "" || strings.Contains(cmd.output, "Backup completed successfully") {
		t.Errorf("backup output %q", cmd.output)
	}
	cmd.SuccessT(t)

	// allowlist
	cmd = TrustpruneHome(home, "allowlist", "--file", "../testdata/us-whitelist.yaml")
	cmd.SuccessT(t)

	// verify cert count
	certsAfter := len(darwinListJSON(t, home))
	if certsBefore <= certsAfter {
		t.Fatalf("certsBefore=%d, certsAfter=%d", certsBefore, certsAfter)
	}

	// verify we can't load our test site
	if err := loadTestSite(t); online(t) && err != nil {
		// Go 1.10 calls 'security verify-cert' without -p ssl, which doesn't see the cert as untrusted.
		t.Fatal("has golang/go#24084 been fixed? - https://github.com/golang/go/issues/24084")
	}

	// restore
	cmd = TrustpruneHome(home, "restore").Trim()
	if cmd.output != "" {
		t.Errorf("restore output %q", cmd.output)
	}
	cmd.SuccessT(t)

	// verify cert count
	certsAfterRestore := len(darwinListJSON(t, home))
	if certsBefore != certsAfterRestore {
		t.Fatalf("certsBefore=%d, certsAfter=%d, certsAfterRestore=%d", certsBefore, certsAfter, certsAfterRestore)
	}

	// verify we can load our test site
	if err := loadTestSite(t); online(t) && err != nil {
		t.Fatalf("expected to be able to load our test site, err=%v", err)
	}
}

var loadTestSiteSourceCode = []byte(`package main
import "net/http"

func main() {
	// test site, anything without a US root
	req, err := http.NewRequest("GET", "https://fnb.co.za", nil)
	if err != nil {
		defer panic("A: " + err.Error())
	}
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		defer panic("B: " + err.Error())
	}
	if resp != nil && resp.Body != nil {
		if err := resp.Body.Close(); err != nil {
			panic("C: " + err.Error())
		}
	}
}`)

// loadTestSite needs to drop down back into a shell and then run some Go code,
// which on darwin uses the platform certs (Keychain), to attempt a connection
// against the target host.
//
// We can't just call `x509.SystemCertPool()` again, because under the hood it
// is protected by a `sync.Once`, so our changes aren't reflected until the next run.
func loadTestSite(t *testing.T) error {
	t.Helper()

	// render our Go code to another file and then `go run` it.
	tmp, err := os.CreateTemp("", "load-our test site")
	if err != nil {
		t.Fatalf("error creating temp dir for loadTestSite, err=%v", err)
	}
	err = os.WriteFile(tmp.Name(), loadTestSiteSourceCode, 0644)
	if err != nil {
		t.Fatalf("error writing loadTestSite source code to %s, err=%v", tmp.Name(), err)
	}
	if err := tmp.Sync(); err != nil {
		t.Fatalf("error syncing loadTestSite source code to %s, err=%v", tmp.Name(), err)
	}
	// go requires files have a .go suffix, but symlinks work just as fine too
	dir, _ := filepath.Split(tmp.Name())
	filename := filepath.Join(dir, fmt.Sprintf("our test site%d.go", time.Now().Unix()))
	err = os.Symlink(tmp.Name(), filename)
	if err != nil {
		t.Fatalf("error symlinking our test site source file, err=%v", err)
	}
	defer os.Remove(filename)

	cmd := exec.Command("go", "run", filename)
	cmd.Env = []string{
		// Running this with cgo doesn't seem to work because of a cache around the trustd deamon.
		// Chrome doesn't seem to have the same problem, but I haven't tracked down what they're doing.
		//
		// I looked into clearing this cache with a cgo specific wrapper (i.e. SecTrustSettingsPurgeUserAdminCertsCache)
		// but couldn't get it working. There are some Sec*Priv.h header files which don't seem to be symlinked in with the
		// rest of #include <Security/Security.h> files.
		//
		// Either way we compile trustprune without cgo so it doesn't seem like a big leap to run this test without cgo.
		//
		// https://github.com/practicalswift/osx/blob/27f6b27ca6e76018240c126c94059d859760981d/src/security/OSX/trustd/trustd.c#L628
		// https://github.com/practicalswift/osx/blob/27f6b27ca6e76018240c126c94059d859760981d/src/security/OSX/libsecurity_keychain/lib/SecTrustSettings.cpp#L936-L940
		"CGO_ENABLED=0",
	}
	if debug {
		cmd.Env = append(cmd.Env, "GODEBUG=x509roots=1")
	}
	out, err := cmd.CombinedOutput()
	if debug {
		fmt.Printf(`Command: %s
Output:
%s`, strings.Join(cmd.Args, " "), string(out))
	}
	if err != nil {
		return fmt.Errorf("error running loadTestSite code, err=%v, output=%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Firefox tests
// func TestIntegration__firefox(t *testing.T) {
// 	if !online(t) {
// 		t.Skip("offline, can't run firefox tests (no NSS setup)")
// 	}

// 	// Make a request using the Keychain to get it ready
// 	// travis needs this
// 	cmd := Command("timeout", strings.Split("15s firefox --headless https://google.com 2>&1 >> /var/log/firefox.log", " ")...)
// 	cmd.SuccessT(t)

// 	// Verify firefox has found certificates
// 	cmd = Trustprune("list", "--app", "firefox", "--count").Trim()
// 	cmd.SuccessT(t)
// 	cmd.CmpIntF(t, func(i int) bool { return i > 1 })
// }

// darwinTempKeychainPassword unlocks the temporary keychain. It is not a
// secret: the keychain lives in a temp directory for the test run only.
const darwinTempKeychainPassword = "trustprune-test"

var (
	darwinTempHomeOnce sync.Once
	darwinTempHomeDir  string
	darwinTempHomeErr  error
)

// darwinTempHome returns a temp HOME whose Library/Keychains holds a new
// login.keychain-db created with security create-keychain. trustprune finds
// the login keychain under $HOME, so running it with HOME set to this
// directory keeps the real login keychain untouched. The directory is left
// for the OS to clean up, because the add and allowlist/restore tests share
// it.
func darwinTempHome(t *testing.T) string {
	t.Helper()
	darwinTempHomeOnce.Do(func() {
		home, err := os.MkdirTemp("", "trustprune-darwin-home")
		if err != nil {
			darwinTempHomeErr = err
			return
		}
		dir := filepath.Join(home, "Library", "Keychains")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			darwinTempHomeErr = err
			return
		}
		keychain := filepath.Join(dir, "login.keychain-db")

		// create-keychain adds the new keychain to the user search list.
		// Put the previous search list back so the temp keychain is not
		// searched by other processes.
		before, err := exec.Command("security", "list-keychains", "-d", "user").Output()
		if err != nil {
			darwinTempHomeErr = fmt.Errorf("security list-keychains: %w", err)
			return
		}
		// -p passes the password on the command line, so security does not
		// prompt on a TTY (without it, create-keychain fails with exit 255).
		if out, err := exec.Command("security", "create-keychain", "-p", darwinTempKeychainPassword, keychain).CombinedOutput(); err != nil {
			darwinTempHomeErr = fmt.Errorf("security create-keychain: %w: %s", err, strings.TrimSpace(string(out)))
		}
		if restoreErr := restoreUserKeychainSearchList(string(before)); restoreErr != nil && darwinTempHomeErr == nil {
			darwinTempHomeErr = restoreErr
		}
		if darwinTempHomeErr != nil {
			return
		}
		if out, err := exec.Command("security", "unlock-keychain", "-p", darwinTempKeychainPassword, keychain).CombinedOutput(); err != nil {
			darwinTempHomeErr = fmt.Errorf("security unlock-keychain: %w: %s", err, strings.TrimSpace(string(out)))
			return
		}
		darwinTempHomeDir = home
	})
	if darwinTempHomeErr != nil {
		t.Fatal(darwinTempHomeErr)
	}
	return darwinTempHomeDir
}

// restoreUserKeychainSearchList sets the user keychain search list to the
// paths printed by security list-keychains, one quoted path per line.
func restoreUserKeychainSearchList(list string) error {
	args := []string{"list-keychains", "-d", "user", "-s"}
	for _, line := range strings.Split(list, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if unquoted, err := strconv.Unquote(line); err == nil {
			line = unquoted
		}
		args = append(args, line)
	}
	if len(args) == 4 {
		return nil
	}
	if out, err := exec.Command("security", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("security list-keychains -s: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// darwinListJSON runs trustprune list --format json with HOME set to home
// and returns the SHA-256 fingerprints it prints.
func darwinListJSON(t *testing.T, home string) []string {
	t.Helper()
	cmd := TrustpruneHome(home, "list", "--format", "json").Trim()
	cmd.SuccessT(t)
	var rows []struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.Unmarshal([]byte(cmd.output), &rows); err != nil {
		t.Fatalf("list --format json: %v\n%s", err, cmd.output)
	}
	fps := make([]string, 0, len(rows))
	for _, r := range rows {
		fps = append(fps, strings.ToLower(r.SHA256))
	}
	return fps
}

func containsFP(fps []string, fp string) bool {
	for _, f := range fps {
		if f == strings.ToLower(fp) {
			return true
		}
	}
	return false
}
