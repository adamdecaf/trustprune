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
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/x509"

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

// TestMain runs the suite and then removes the temporary HOME and keychain
// shared by the darwin add and allowlist/restore tests.
func TestMain(m *testing.M) {
	code := m.Run()
	if darwinKeepTempHome && darwinTempHomeDir != "" {
		fmt.Fprintf(os.Stderr, "keeping temporary HOME %s: putting back the original system trust settings or System.keychain certificates failed, and it holds the admin trust settings saved before allowlist\n", darwinTempHomeDir)
	} else {
		cleanupDarwinTempHome()
	}
	os.Exit(code)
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

	// The list above reads the temporary keychain, not the real user's trust
	// settings or login keychain. If the fixture already has a user trust
	// record, or is already in the real login keychain, stop here, before
	// the cleanup below is registered, so cleanup never removes a trust
	// record this test did not create.
	name := certutil.StringifyPKIXName(certs[0].Subject)
	if has, err := darwinUserTrustHas(certs[0]); err != nil {
		t.Fatalf("checking the user trust settings: %v", err)
	} else if has {
		t.Fatalf("cert already has a user trust record, please remove it, %s", name)
	}
	if has, err := darwinRealLoginKeychainHas(certutil.GetHexSHA1Fingerprint(*certs[0])); err != nil {
		t.Fatalf("checking the real login keychain: %v", err)
	} else if has {
		t.Fatalf("cert already in the real login keychain, please remove, %s", name)
	}

	// security add-trusted-cert records user trust settings outside HOME, so
	// the temporary keychain isolates the certificate but not its trust
	// record. Remove that trust record from the real user's trust domain
	// when the test ends, even on failure. The command runs with the real
	// environment, not the temp HOME. Failures are logged so they can't hide
	// the test's own result. The certificate itself stays in the temp
	// keychain, which is deleted with the temp HOME.
	t.Cleanup(func() {
		abs, err := filepath.Abs(where)
		if err != nil {
			abs = where
		}
		if out, err := exec.Command("security", "remove-trusted-cert", abs).CombinedOutput(); err != nil {
			t.Logf("cleanup: security remove-trusted-cert: %v: %s", err, strings.TrimSpace(string(out)))
		}
	})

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

	// allowlist writes Never Trust settings to the device-wide admin trust
	// settings and copies each denied certificate into
	// /Library/Keychains/System.keychain. restore undoes the denials, but it
	// also resets pre-existing Apple-root overrides, so a successful CLI
	// restore does not prove the original state is back. On every exit path,
	// including after the test's own restore succeeds, compare the current
	// admin and system trust settings with the snapshot taken before
	// allowlist. If they differ, import the admin trust settings export saved
	// before allowlist (or empty admin settings if none existed) and compare
	// again. Then delete only the System.keychain certificate copies whose
	// SHA-1 hash was not there before allowlist and that are Apple system
	// roots. allowlist copies the roots it does not match into
	// System.keychain, and restore resets every Apple root, including
	// allowlisted ones, by adding it to System.keychain and then deleting it,
	// so a failed delete can leave an allowlisted root there. A newly added
	// certificate outside the system roots is left alone and is not a
	// cleanup failure. restore also deletes System.keychain copies of roots
	// that were there before the test, so cleanup checks that no baseline
	// certificate is missing. A cleanup failure fails the test. Cleanup does
	// not run trustprune restore, which can reset pre-existing denied system
	// roots.
	// If the settings cannot be read or put back, they still differ
	// afterward, the added certificate copies cannot be read or deleted, or
	// System.keychain lost a baseline certificate, the temp HOME, which holds
	// the saved admin trust settings, is kept and its path is logged, and the
	// test fails.
	//
	// The saved settings stay in the temp HOME and are not copied to the real
	// HOME, so a kill that skips cleanups leaves the settings allowlist wrote
	// until someone restores them (#559).
	//
	// Limitation: security trust-settings-import -d replaces the whole admin
	// trust domain, and macOS security has no command that merges admin trust
	// settings one entry at a time. An admin trust change made by someone
	// else on the runner while this test runs, or between the comparison and
	// the import, can therefore be overwritten when cleanup imports the saved
	// export, and the check afterward compares against the old snapshot, so
	// it would not notice. This test only runs on disposable CI runners,
	// gated by inCI() and INTEGRATION=1.
	trustBefore, err := darwinSystemTrustSnapshot()
	if err != nil {
		t.Fatalf("snapshot system trust settings: %v", err)
	}
	adminBefore, adminBeforeExisted, err := darwinExportAdminTrust(home)
	if err != nil {
		t.Fatalf("save admin trust settings: %v", err)
	}
	systemCertsBefore, err := darwinKeychainCertSHA1s(darwinSystemKeychain)
	if err != nil {
		t.Fatalf("snapshot System.keychain certificates: %v", err)
	}
	systemRoots, err := darwinKeychainCertSHA1s(darwinSystemRootCertificates)
	if err != nil {
		t.Fatalf("list the Apple system roots: %v", err)
	}
	t.Cleanup(func() {
		trustAfter, err := darwinSystemTrustSnapshot()
		switch {
		case err != nil:
			// Unknown whether this test changed the settings. Keep the
			// saved settings so they can still be put back by hand.
			darwinKeepTempHome = true
			t.Errorf("cleanup: snapshot system trust settings: %v; keeping %s", err, home)
		case trustAfter != trustBefore:
			if err := darwinRestoreAdminTrust(adminBefore, adminBeforeExisted); err != nil {
				// Keep the temp HOME, which holds the saved admin trust
				// settings, so they can still be put back.
				darwinKeepTempHome = true
				t.Errorf("cleanup: restoring the saved admin trust settings failed: %v; keeping %s", err, home)
			} else if trustRestored, err := darwinSystemTrustSnapshot(); err != nil || trustRestored != trustBefore {
				darwinKeepTempHome = true
				t.Errorf("cleanup: admin and system trust settings do not match the ones saved before allowlist (err=%v); keeping %s", err, home)
			}
		}
		if err := darwinCleanupSystemKeychainCerts(systemCertsBefore, systemRoots); err != nil {
			darwinKeepTempHome = true
			t.Errorf("cleanup: checking the certificates in %s failed: %v; keeping %s", darwinSystemKeychain, err, home)
		}
	})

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
	darwinTempKeychain string
	darwinTempHomeErr  error

	// darwinKeepTempHome is set when the allowlist cleanup could not put the
	// original trust settings or System.keychain certificates back, so
	// TestMain keeps the temp HOME and the saved admin trust settings for
	// recovery.

	// darwinSystemKeychain is where allowlist records distrust on macOS and
	// copies the denied certificates.
	darwinSystemKeychain = "/Library/Keychains/System.keychain"

	// darwinSystemRootCertificates is the bundled set of Apple system roots.
	// allowlist reads it to decide which certificates to distrust.
	darwinSystemRootCertificates = "/System/Library/Keychains/SystemRootCertificates.keychain"
	darwinKeepTempHome           bool
)

// darwinTempHome returns a temp HOME whose Library/Keychains holds a new
// login.keychain-db created with security create-keychain. trustprune finds
// the login keychain under $HOME, so running it with HOME set to this
// directory keeps the real login keychain untouched. The add and
// allowlist/restore tests share the directory; TestMain removes it after the
// suite.
func darwinTempHome(t *testing.T) string {
	t.Helper()
	darwinTempHomeOnce.Do(setupDarwinTempHome)
	if darwinTempHomeErr != nil {
		t.Fatal(darwinTempHomeErr)
	}
	return darwinTempHomeDir
}

func setupDarwinTempHome() {
	home, err := os.MkdirTemp("", "trustprune-darwin-home")
	if err != nil {
		darwinTempHomeErr = err
		return
	}
	darwinTempHomeDir = home
	dir := filepath.Join(home, "Library", "Keychains")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		darwinTempHomeErr = err
		cleanupDarwinTempHome()
		return
	}
	keychain := filepath.Join(dir, "login.keychain-db")

	// -p passes the password on the command line, so security does not
	// prompt on a TTY (without it, create-keychain fails with exit 255).
	out, createErr := exec.Command("security", "create-keychain", "-p", darwinTempKeychainPassword, keychain).CombinedOutput()
	if _, statErr := os.Stat(keychain); statErr == nil {
		darwinTempKeychain = keychain
	}
	// create-keychain adds the new keychain to the user search list. Remove
	// only that entry from the current list, which keeps other entries
	// better than restoring an old snapshot. An entry another process adds
	// between this read and the write can still be lost.
	listErr := removeFromUserKeychainSearchList(keychain)
	switch {
	case createErr != nil:
		darwinTempHomeErr = fmt.Errorf("security create-keychain: %w: %s", createErr, strings.TrimSpace(string(out)))
	case listErr != nil:
		darwinTempHomeErr = listErr
	default:
		if out, err := exec.Command("security", "unlock-keychain", "-p", darwinTempKeychainPassword, keychain).CombinedOutput(); err != nil {
			darwinTempHomeErr = fmt.Errorf("security unlock-keychain: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if darwinTempHomeErr != nil {
		// Remove the partial keychain, its search-list entry, and the temp HOME.
		cleanupDarwinTempHome()
	}
}

// cleanupDarwinTempHome deletes the temporary keychain, removes it from the
// user keychain search list if it is still there, and removes the temp HOME.
func cleanupDarwinTempHome() {
	if darwinTempKeychain != "" {
		if out, err := exec.Command("security", "delete-keychain", darwinTempKeychain).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup: security delete-keychain %s: %v: %s\n", darwinTempKeychain, err, strings.TrimSpace(string(out)))
		}
		if err := removeFromUserKeychainSearchList(darwinTempKeychain); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup: %v\n", err)
		}
		darwinTempKeychain = ""
	}
	if darwinTempHomeDir != "" {
		if err := os.RemoveAll(darwinTempHomeDir); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup: remove %s: %v\n", darwinTempHomeDir, err)
		}
		darwinTempHomeDir = ""
	}
}

// removeFromUserKeychainSearchList rewrites the user keychain search list
// without keychain, keeping the other entries it read. It does nothing when
// keychain is not on the list. An entry another process adds between the
// read and the write can still be lost.
func removeFromUserKeychainSearchList(keychain string) error {
	out, err := exec.Command("security", "list-keychains", "-d", "user").Output()
	if err != nil {
		return fmt.Errorf("security list-keychains: %w", err)
	}
	args := []string{"list-keychains", "-d", "user", "-s"}
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if unquoted, err := strconv.Unquote(line); err == nil {
			line = unquoted
		}
		if line == keychain || filepath.Clean(line) == filepath.Clean(keychain) {
			found = true
			continue
		}
		args = append(args, line)
	}
	if !found {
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

// darwinUserTrustHas reports whether the real user's trust settings domain
// has a record for cert, matched by the certificate's SHA-1 fingerprint.
// security dump-trust-settings labels each entry only with the certificate's
// subject summary, which another certificate can share, so this exports the
// user trust settings instead. The exported plist keys each entry in its
// trustList by the uppercase SHA-1 digest of the certificate.
func darwinUserTrustHas(cert *x509.Certificate) (bool, error) {
	dir, err := os.MkdirTemp("", "trustprune-user-trust")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "user.plist")
	out, err := exec.Command("/usr/bin/security", "trust-settings-export", path).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "No Trust Settings were found") {
			return false, nil
		}
		return false, fmt.Errorf("security trust-settings-export: %w: %s", err, strings.TrimSpace(string(out)))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		xmlPath := filepath.Join(dir, "user.xml")
		if out, err := exec.Command("/usr/bin/plutil", "-convert", "xml1", "-o", xmlPath, path).CombinedOutput(); err != nil {
			return false, fmt.Errorf("plutil -convert xml1: %w: %s", err, strings.TrimSpace(string(out)))
		}
		if data, err = os.ReadFile(xmlPath); err != nil {
			return false, err
		}
	}
	sha1 := strings.ToUpper(certutil.GetHexSHA1Fingerprint(*cert))
	return darwinTrustPlistHasCert(data, sha1)
}

// darwinTrustPlistHasCert reports whether an XML trust settings export has a
// trustList entry keyed by sha1, the certificate's uppercase SHA-1 digest.
func darwinTrustPlistHasCert(data []byte, sha1 string) (bool, error) {
	var plist struct {
		Dict struct {
			Items []darwinPlistItem `xml:",any"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal(data, &plist); err != nil {
		return false, fmt.Errorf("parse user trust settings export: %w", err)
	}
	items := plist.Dict.Items
	for i := 0; i+1 < len(items); i++ {
		if items[i].XMLName.Local != "key" || strings.TrimSpace(items[i].Value) != "trustList" {
			continue
		}
		if items[i+1].XMLName.Local != "dict" {
			return false, fmt.Errorf("parse user trust settings export: trustList is not a dict")
		}
		entries := items[i+1].Items
		for j := 0; j < len(entries); j++ {
			if entries[j].XMLName.Local == "key" && strings.EqualFold(strings.TrimSpace(entries[j].Value), sha1) {
				return true, nil
			}
		}
		return false, nil
	}
	return false, nil
}

// darwinPlistItem is one element inside a plist dict: a key, or the value
// that follows it. A dict value keeps its own children in Items.
type darwinPlistItem struct {
	XMLName xml.Name
	Value   string            `xml:",chardata"`
	Items   []darwinPlistItem `xml:",any"`
}

// darwinRealLoginKeychainHas reports whether the real login keychain, under
// the real HOME, holds a certificate with the given SHA-1 fingerprint. A
// missing login keychain holds nothing.
func darwinRealLoginKeychainHas(sha1 string) (bool, error) {
	base := filepath.Join(os.Getenv("HOME"), "Library", "Keychains", "login.keychain")
	sha1 = strings.ToUpper(strings.ReplaceAll(sha1, ":", ""))
	for _, kc := range []string{base, base + "-db"} {
		if _, err := os.Stat(kc); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return false, err
		}
		hashes, err := darwinKeychainCertSHA1s(kc)
		if err != nil {
			return false, err
		}
		if _, ok := hashes[sha1]; ok {
			return true, nil
		}
	}
	return false, nil
}

// darwinKeychainCertSHA1s returns the SHA-1 hashes of the certificates in
// keychain, uppercase and without colons.
func darwinKeychainCertSHA1s(keychain string) (map[string]struct{}, error) {
	out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-Z", keychain).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("security find-certificate %s: %w: %s", keychain, err, strings.TrimSpace(string(out)))
	}
	hashes := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		if h, ok := strings.CutPrefix(strings.TrimSpace(line), "SHA-1 hash: "); ok {
			hashes[strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(h), ":", ""))] = struct{}{}
		}
	}
	return hashes, nil
}

// darwinCleanupSystemKeychainCerts removes the System.keychain certificate
// copies this test could have added, and reports copies it could not remove
// and baseline certificates that are missing.
//
// It deletes the certificates whose SHA-1 hash is not in before and is in
// roots, the Apple system roots, which are the only certificates this
// test's allowlist and restore can add there. Certificates that were there
// before are left alone, and so is a newly added certificate outside roots,
// which this test did not add. It then checks that none of the added copies
// remain, and that no certificate in before is missing: restore deletes
// System.keychain copies of roots that were there before the test, and
// neither restore nor the saved trust settings put those copies back. A
// missing baseline certificate is reported, not restored, because the test
// does not save the certificate data.
//
// System.keychain holds admin-installed certificates and overrides, not the
// Apple roots themselves, which live in the system roots keychain. On a
// runner where System.keychain held no certificates before the test, the
// baseline check has nothing to miss. If another process removes a baseline
// certificate during the test, that is reported too.
//
// Deleting from System.keychain needs root, so it runs through sudo -n and
// fails instead of prompting.
func darwinCleanupSystemKeychainCerts(before, roots map[string]struct{}) error {
	after, err := darwinKeychainCertSHA1s(darwinSystemKeychain)
	if err != nil {
		return err
	}
	var added []string
	for h := range after {
		if _, ok := before[h]; ok {
			continue
		}
		if _, ok := roots[h]; !ok {
			continue
		}
		added = append(added, h)
	}
	sort.Strings(added)
	var errs []error
	for _, h := range added {
		out, err := exec.Command("sudo", "-n", "/usr/bin/security", "delete-certificate", "-Z", h, darwinSystemKeychain).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "Unable to delete certificate matching") {
			errs = append(errs, fmt.Errorf("sudo -n security delete-certificate -Z %s: %w: %s", h, err, strings.TrimSpace(string(out))))
		}
	}
	left, err := darwinKeychainCertSHA1s(darwinSystemKeychain)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	var remaining, missing []string
	for h := range left {
		if _, ok := before[h]; ok {
			continue
		}
		if _, ok := roots[h]; !ok {
			continue
		}
		remaining = append(remaining, h)
	}
	for h := range before {
		if _, ok := left[h]; !ok {
			missing = append(missing, h)
		}
	}
	sort.Strings(remaining)
	sort.Strings(missing)
	for _, h := range remaining {
		errs = append(errs, fmt.Errorf("certificate %s is still in %s", h, darwinSystemKeychain))
	}
	if len(missing) > 0 {
		errs = append(errs, fmt.Errorf("%s lost baseline certificate(s) %s that were there before allowlist", darwinSystemKeychain, strings.Join(missing, ", ")))
	}
	return errors.Join(errs...)
}

// darwinSystemTrustSnapshot returns the admin and system trust settings
// exports, which hold the device-wide distrust settings allowlist writes. A
// domain with no settings contributes an empty export.
func darwinSystemTrustSnapshot() (string, error) {
	dir, err := os.MkdirTemp("", "trustprune-trust-snapshot")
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
				b.WriteString(d.name + ":\n")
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

// darwinAdminTrustEmpty is an admin trust settings export with no entries.
// Importing it clears admin trust settings that did not exist before.
const darwinAdminTrustEmpty = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustVersion</key>
	<integer>1</integer>
	<key>trustList</key>
	<dict/>
</dict>
</plist>
`

// darwinExportAdminTrust saves the admin trust settings export under home and
// returns its path. existed is false when the admin domain has no settings.
func darwinExportAdminTrust(home string) (path string, existed bool, err error) {
	path = filepath.Join(home, "admin-trust-settings-before.plist")
	out, err := exec.Command("/usr/bin/security", "trust-settings-export", "-d", path).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "No Trust Settings were found") {
			return path, false, nil
		}
		return path, false, fmt.Errorf("security trust-settings-export -d: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return path, true, nil
}

// darwinRestoreAdminTrust replaces the admin trust settings with the export
// saved by darwinExportAdminTrust, or with empty settings when none existed.
// Importing admin trust settings needs root, so it runs through sudo -n and
// fails instead of prompting.
func darwinRestoreAdminTrust(path string, existed bool) error {
	if !existed {
		path = path + ".empty"
		if err := os.WriteFile(path, []byte(darwinAdminTrustEmpty), 0600); err != nil {
			return err
		}
	}
	out, err := exec.Command("sudo", "-n", "/usr/bin/security", "trust-settings-import", "-d", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sudo -n security trust-settings-import -d: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
