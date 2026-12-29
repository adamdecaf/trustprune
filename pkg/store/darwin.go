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

package store

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

var (
	// systemRootCertificates is the bundled set of CA's from Apple.
	//
	// After "System Integrity Protection" was added to macs not even root can modify files
	// like /System/Library/Keychains/SystemRootCertificates.keychain, because many (all?) files
	// under /System are write/modify protected. There is some super-hacky way to reboot and disable
	// that, but we'd never go down that route.
	//
	// SIP: https://support.apple.com/en-ca/HT204899
	// https://superuser.com/questions/1070664/security-seckeychainitemdelete-unixoperation-not-permitted-on-os-x-when-tryi
	systemRootCertificates = "/System/Library/Keychains/SystemRootCertificates.keychain"

	// systemKeychain is the device wide keychain. If a login keychain doesn't specify an override then the trust
	// is pulled from here. We're free to modify this with sudo
	systemKeychain = "/Library/Keychains/System.keychain"

	// loginKeychain represents the default location for the user's 'login.keychain', which
	// is typically where overrides (e.g. corporate CA's) are installed into.
	loginKeychain = filepath.Join(file.HomeDir(), "/Library/Keychains/login.keychain")

	// Sierra+ stores the login keychain as login.keychain-db. The security CLI
	// still accepts 'login.keychain' as an alias, but os.Stat does not.

	// Folder under ~/Library/trustprune/ to put backups
	darwinBackupDir = "darwin"
)

// Docs
// https://www.apple.com/certificateauthority/ca_program.html

// darwinStore represents the structure of a `store.Store`, but for the darwin (OSX and
// macOS) platform.
//
// Within the code a cli tool called `security` is often used to extract and modify the
// trust settings of installed certificates in the various Keychains.
//
// https://developer.apple.com/legacy/library/documentation/Darwin/Reference/ManPages/man1/security.1.html
type darwinStore struct{}

var (
	_ Store    = darwinStore{}
	_ Lister   = darwinStore{}
	_ Modifier = darwinStore{}
	_ Saver    = darwinStore{}
	_ Informer = darwinStore{}
)

func platform() Store {
	return darwinStore{}
}

// darwinAdminTrustExport runs security trust-settings-export -d to write the
// admin trust settings to path. Tests replace this so they do not read the
// live admin trust settings.
var darwinAdminTrustExport = runDarwinAdminTrustExport

func runDarwinAdminTrustExport(path string) ([]byte, error) {
	return exec.Command("/usr/bin/security", "trust-settings-export", "-d", path).CombinedOutput()
}

// darwinAdminTrustImport runs security trust-settings-import -d to replace
// the admin trust settings with the record in the file at path. Importing
// admin trust settings needs root or admin authentication, so it runs
// through sudo like the other admin trust changes. Tests replace this so
// they do not change the live admin trust settings.
var darwinAdminTrustImport = runDarwinAdminTrustImport

func runDarwinAdminTrustImport(path string) ([]byte, error) {
	cmd, err := file.SudoCommand("/usr/bin/security", "trust-settings-import", "-d", path)
	if err != nil {
		return nil, err
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if perr := darwinPrivilegeError(cmd, err, out); perr != err {
			return out, perr
		}
	}
	return out, err
}

// darwinRestoreLegacyAdminTrust clears Never Trust on Apple system roots,
// the admin trust behavior of restore for a backup with no admin trust
// settings record. Tests replace this so they do not change live trust.
var darwinRestoreLegacyAdminTrust = restoreDarwinLegacyAdminTrust

// darwinRestoreLoginKeychain re-adds login keychain certificates missing
// from the login keychain exports read during preflight from dir. Tests
// replace this so they do not read or change the login keychain.
var darwinRestoreLoginKeychain = restoreDarwinLoginKeychainCerts

// darwinLoginExport is one login keychain export from a backup, read once
// during restore preflight.
type darwinLoginExport struct {
	name string
	data []byte
}

// darwinReadLoginCerts reads the certificates stored in the login keychain
// at the given path. Tests replace this to make the login keychain export
// fail without depending on how security treats a given file.
var darwinReadLoginCerts = readInstalledCerts

// darwinAddTrustedCert runs security add-trusted-cert for one certificate
// file. Tests replace this so they do not touch the login keychain.
var darwinAddTrustedCert = runDarwinAddTrustedCert

func runDarwinAddTrustedCert(resultType, keychain, certPath string) ([]byte, error) {
	cmd := exec.Command("security", "add-trusted-cert", "-r", resultType, "-p", "ssl", "-k", keychain, certPath)
	return cmd.CombinedOutput()
}

func darwinAddTrustedCertError(cert *x509.Certificate, out []byte, err error) error {
	name := "certificate"
	if cert != nil {
		name = cert.Subject.String()
	}
	msg := strings.TrimSpace(string(out))
	if msg == "" {
		return fmt.Errorf("add: security add-trusted-cert failed for %s: %w", name, err)
	}
	return fmt.Errorf("add: security add-trusted-cert failed for %s: %w: %s", name, err, msg)
}

func (s darwinStore) Add(certs []*x509.Certificate) error {
	if DryRun() {
		details := reportDryRunCerts("add", certs)
		reportDryRun("add certificates to", "darwin", loginKeychainFile(), details...)
		return nil
	}

	dir, err := os.MkdirTemp("", "trustprune-add")
	if err != nil {
		return fmt.Errorf("add: error creating temp dir err=%w", err)
	}
	defer os.RemoveAll(dir)

	for i := range certs {
		// Write each cert to its own file and then add it
		fp := certutil.GetHexSHA256Fingerprint(*certs[i])
		path := filepath.Join(dir, fmt.Sprintf("%s.pem", fp))
		err := certutil.ToFile(path, certs[i:i+1])
		if err != nil {
			return fmt.Errorf("add: error writing cert %s to tempfile %s, err=%w", certs[i].Subject, path, err)
		}

		// add cert to keychain
		resultType := "unspecified"
		if certs[i].IsCA {
			resultType = "trustAsRoot"
		}

		out, err := darwinAddTrustedCert(resultType, loginKeychainFile(), path)
		if err != nil {
			return darwinAddTrustedCertError(certs[i], out, err)
		}
	}
	return nil
}

func (s darwinStore) Backup() error {
	if DryRun() {
		reportDryRun("backup", "darwin", loginKeychainFile(),
			"export trusted certificates from the login keychain into ~/Library/trustprune/darwin/<timestamp>/")
		return nil
	}

	// setup (and create) backup (parent) dir
	root, err := getBackupDir(darwinBackupDir)
	if err != nil {
		return fmt.Errorf("backup: error getting backup dir, err=%w", err)
	}
	// Write the backup into a hidden staging directory in the backup
	// directory, and publish it under its timestamp name only once every
	// write has succeeded. A backup that fails partway, such as during the
	// admin trust export, then leaves no timestamp directory that restore
	// could pick as the newest backup.
	staging, err := os.MkdirTemp(root, darwinBackupStagingPrefix+"*")
	if err != nil {
		return fmt.Errorf("backup: error creating staging dir, err=%w", err)
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(staging)
		}
	}()

	// Record the admin trust settings, which hold the device-wide
	// overrides such as the Never Trust settings allowlist writes, next to
	// the login keychain exports. An admin domain with no settings is
	// recorded as absent. This happens before the login keychain check, so
	// a missing login keychain still leaves the settings recorded.
	if err := saveDarwinAdminTrustBackup(staging, darwinAdminTrustExport); err != nil {
		return fmt.Errorf("backup: error saving admin trust settings, err=%w", err)
	}

	// Backup the certificates from the login keychain and export each into a separate file
	// The backup format looks like this: darwin/$time/$keychain-name/$fingerprint.crt
	// Files are PEM encoded x509 certificates.
	_, fname := filepath.Split(loginKeychain)
	login := loginKeychainFile()
	if _, err := os.Stat(login); os.IsNotExist(err) {
		if debug {
			fmt.Printf("store/darwin: Backup: skipping login keychain as it's missing")
		}
		// Keep an empty login.keychain/ directory, which restore accepts as
		// a backup of zero login certificates. Without it, restore rejects
		// the backup, and --if-changed --keep 1 could replace a usable
		// backup with one that cannot be restored.
		if err := os.Mkdir(filepath.Join(staging, fname), os.ModeDir|backupDirPerms); err != nil {
			return fmt.Errorf("backup: error creating empty login keychain backup dir, err=%w", err)
		}
	} else {
		certs, err := darwinReadLoginCerts(login)
		if err != nil {
			return fmt.Errorf("backup: error reading installed certs from %s, err=%w", login, err)
		}
		dir, err := getBackupDir(filepath.Join(staging, fname))
		if err != nil {
			return fmt.Errorf("backup: error getting backup dir, err=%w", err)
		}

		// Write each certificate to the underlying fs
		for i := range certs {
			fp := certutil.GetHexSHA256Fingerprint(*certs[i])
			where := filepath.Join(dir, fmt.Sprintf("%s.crt", fp))

			err = certutil.ToFile(where, certs[i:i+1]) // avoid creating a new slice
			if err != nil {
				return fmt.Errorf("backup: error writing cert %s to temp file %s, err=%w", certs[i].Subject, where, err)
			}
		}
	}

	if _, err := publishDarwinBackupDir(root, staging); err != nil {
		return fmt.Errorf("backup: error publishing backup dir, err=%w", err)
	}
	published = true
	return nil
}

func (s darwinStore) GetLatestBackup() (string, error) {
	dir, err := getLatestStoreBackup(darwinBackupDir)
	if err != nil {
		return "", fmt.Errorf("restore: error reading backup dir, err=%w", err)
	}
	return dir, nil
}

func (s darwinStore) GetInfo() *Info {
	return &Info{
		Name:    "Darwin (OSX)",
		Version: s.version(),
		Path:    systemKeychain,
	}
}

// Show OS version
// From: https://superuser.com/questions/75166/how-to-find-out-mac-os-x-version-from-terminal
func (s darwinStore) version() string {
	out, err := exec.Command("sw_vers", "-productVersion").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (s darwinStore) List(opts *ListOptions) ([]*x509.Certificate, error) {
	if opts == nil {
		opts = &ListOptions{Trusted: true}
	}

	installed, err := readInstalledCerts(darwinKeychainPaths()...)
	if err != nil {
		return nil, err
	}

	// verify-cert -p ssl treats each item as an SSL *server* cert. Root CAs
	// typically have no SSL EKU, so that check drops the whole store (0 certs
	// on a clean GitHub Actions runner). Trust settings are one `security`
	// invocation per domain instead of one process per certificate.
	trust := readDarwinTrustSettings()

	pool := certutil.Pool{}
	for i := range installed {
		denied := trust.certDenied(installed[i])
		if denied {
			if opts.Untrusted {
				pool.Add(installed[i])
			}
			continue
		}
		if opts.Trusted {
			pool.Add(installed[i])
		}
	}
	return pool.GetCertificates(), nil
}

// backupTrustEntries returns every installed certificate with its trust
// setting (denied, trusted, or default) for the backup content hash.
// Every copy is an entry, so a duplicate added to or removed from a second
// keychain changes the hash, and a trust dump that fails fails the hash.
//
// Each keychain is read on its own and named in the entry, so moving a
// certificate between keychains (Backup exports only the login keychain)
// changes the hash.
func (s darwinStore) backupTrustEntries() ([]backupTrustEntry, error) {
	type located struct {
		keychain string
		cert     *x509.Certificate
	}
	var installed []located
	for _, kc := range darwinKeychainPaths() {
		if !file.Exists(kc) {
			continue
		}
		certs, err := readInstalledCertsAll(kc)
		if err != nil {
			return nil, err
		}
		for _, c := range certs {
			installed = append(installed, located{keychain: kc, cert: c})
		}
	}
	trust, err := readDarwinTrustSettingsChecked(true)
	if err != nil {
		return nil, err
	}
	out := make([]backupTrustEntry, 0, len(installed))
	for _, l := range installed {
		c := l.cert
		if c == nil {
			continue
		}
		state := "default"
		if trust.certDenied(c) {
			state = "denied"
		} else {
			for _, n := range darwinCertNames(c) {
				if trust.isTrusted(n) {
					state = "trusted"
					break
				}
			}
		}
		out = append(out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: darwinEntryState(l.keychain, state)})
	}
	return out, nil
}

// loginKeychainFile returns the on-disk login keychain path. Sierra+ uses
// login.keychain-db; older systems use login.keychain.
func loginKeychainFile() string {
	db := loginKeychain + "-db"
	if file.Exists(loginKeychain) {
		return loginKeychain
	}
	if file.Exists(db) {
		return db
	}
	return loginKeychain
}

func darwinKeychainPaths() []string {
	paths := []string{systemRootCertificates, systemKeychain, loginKeychain}
	if db := loginKeychain + "-db"; file.Exists(db) {
		paths = append(paths, db)
	}
	return paths
}

type darwinTrustSettings struct {
	trusted map[string]struct{}
	denied  map[string]struct{}
}

func (t darwinTrustSettings) isDenied(name string) bool {
	_, ok := t.denied[name]
	return ok
}

func (t darwinTrustSettings) isTrusted(name string) bool {
	if t.isDenied(name) {
		return false
	}
	_, ok := t.trusted[name]
	return ok
}

func (t darwinTrustSettings) certDenied(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	for _, n := range darwinCertNames(c) {
		if t.isDenied(n) {
			return true
		}
	}
	return false
}

func darwinCertNames(c *x509.Certificate) []string {
	var names []string
	if c.Subject.CommonName != "" {
		names = append(names, c.Subject.CommonName)
	}
	if s := certutil.StringifyPKIXName(c.Subject); s != "" && s != c.Subject.CommonName {
		names = append(names, s)
	}
	return names
}

func readDarwinTrustSettings() darwinTrustSettings {
	t, _ := readDarwinTrustSettingsChecked(false)
	return t
}

// readDarwinTrustSettingsChecked reads the system, admin, and user trust
// domains. With strict, a dump that fails for any reason other than the
// domain having no settings is returned as an error.
func readDarwinTrustSettingsChecked(strict bool) (darwinTrustSettings, error) {
	t := darwinTrustSettings{
		trusted: make(map[string]struct{}),
		denied:  make(map[string]struct{}),
	}
	domains := []struct {
		name  string
		flags []string
	}{
		{"system", []string{"-s"}},
		{"admin", []string{"-d"}},
		{"user", nil},
	}
	for _, d := range domains {
		args := append([]string{"dump-trust-settings"}, d.flags...)
		out, err := exec.Command("/usr/bin/security", args...).CombinedOutput()
		if strict {
			if derr := dumpTrustSettingsErr(d.name, out, err); derr != nil {
				return t, derr
			}
		}
		parseDarwinTrustSettings(string(out), &t)
	}
	return t, nil
}

func parseDarwinTrustSettings(out string, t *darwinTrustSettings) {
	if t.trusted == nil {
		t.trusted = make(map[string]struct{})
	}
	if t.denied == nil {
		t.denied = make(map[string]struct{})
	}

	var current string
	var denied bool
	flush := func() {
		if current == "" {
			return
		}
		if denied {
			t.denied[current] = struct{}{}
		} else {
			t.trusted[current] = struct{}{}
		}
		current = ""
		denied = false
	}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Cert ") {
			if idx := strings.Index(line, ":"); idx >= 0 {
				flush()
				current = strings.TrimSpace(line[idx+1:])
			}
			continue
		}
		if strings.Contains(line, "Result Type") && strings.Contains(line, "Deny") {
			denied = true
		}
	}
	flush()
}

// certTrustedWithSystem calls out to `verify-cert` of the `security` cli tool to check
// if a certificate is still trusted, this comes about when a custom policy has been
// applied typically by the user or System.
func certTrustedWithSystem(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	tmp, err := os.CreateTemp("", "verify-cert")
	if err != nil {
		if debug {
			fmt.Printf("store/darwin: error creating temp file for verify-cert: err=%v\n", err)
		}
		return false
	}
	defer os.Remove(tmp.Name())

	// write pem block somewhere and shell out
	err = certutil.ToFile(tmp.Name(), []*x509.Certificate{cert})
	if err != nil {
		if debug {
			fmt.Printf("store/darwin: error writing cert to tempfile, err=%v\n", err)
		}
		return false
	}

	// We don't specify -k systemKeychain to use the default search path, it's what apps would do.
	cmd := exec.Command("/usr/bin/security", "verify-cert", "-p", "ssl", "-c", tmp.Name())
	out, err := cmd.CombinedOutput()
	if err != nil && debug {
		fmt.Printf("Command ran: %q\n", strings.Join(cmd.Args, " "))
		fmt.Printf("Output was: %s\n", string(out))
	}
	return err == nil
}

// readInstalledCerts pulls certificates from the `security` cli tool that's
// installed. This will return certificates, but not their trust status.
// A certificate in more than one keychain is returned once.
func readInstalledCerts(paths ...string) ([]*x509.Certificate, error) {
	certs, err := readInstalledCertsAll(paths...)
	if err != nil {
		return nil, err
	}
	return dedupeCertsByFingerprint(certs), nil
}

// readInstalledCertsAll is readInstalledCerts without removing repeats, so a
// copy added to or removed from a second keychain is visible.
func readInstalledCertsAll(paths ...string) ([]*x509.Certificate, error) {
	args := []string{"find-certificate", "-a", "-p"}
	args = append(args, paths...)
	cmd := exec.Command("/usr/bin/security", args...)

	out, err := cmd.CombinedOutput()
	if err != nil {
		if debug {
			fmt.Printf("Command ran: %q\n", strings.Join(cmd.Args, " "))
			fmt.Printf("Output was: %s\n", string(out))
		}
		return nil, err
	}
	return certutil.ParsePEM(out)
}

// Remove works to mark certificates not allowlisted as 'Never Trust' in the System keychain.
// This effectively disables the certificate unless the user's login keychain has overrides.
func (s darwinStore) Remove(al allowlist.Allowlist) error {
	// We just want to read the system roots and remove trust in those not allowlisted
	roots, err := readInstalledCerts(systemRootCertificates)
	if err != nil {
		return fmt.Errorf("remove: error reading certs from %s, err=%w", systemRootCertificates, err)
	}

	// Roots that already have a Never Trust setting need no change, so a
	// second run plans nothing.
	denied, err := readDarwinSSLDenials()
	if err != nil {
		return err
	}
	kept, removed, alreadyDenied := splitDarwinAllowlist(roots, denied, al)
	var details []dryRunDetail
	for i := range removed {
		details = append(details, dryRunCertLine(fmt.Sprintf("distrust %s", formatCertLine(removed[i])), removed[i]))
	}
	if finishAllowlist(al, "darwin", systemRootCertificates, kept, removed, nil, nil, details, alreadyDenied) {
		return nil
	}

	// prep a temp file we can re-use
	tmp, err := os.CreateTemp("", "trustprune-darwin-remove")
	if err != nil {
		return fmt.Errorf("remove: error creating temp dir, err=%w", err)
	}
	defer os.Remove(tmp.Name())

	for i := range removed {
		// Root CA isn't part of our allowlist, so we need to remove trust for
		// it in the system keychain
		err = certutil.ToFile(tmp.Name(), removed[i:i+1]) // avoid new slice
		if err != nil {
			return fmt.Errorf("error writing to temp file %s, err=%v", tmp.Name(), err)
		}

		// mark the certificate as 'Never Trust' in the system keychain
		cmd, serr := file.SudoCommand("/usr/bin/security", "add-trusted-cert", "-d", "-r", "deny", "-p", "ssl", "-k", systemKeychain, tmp.Name())
		if serr != nil {
			return serr
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if debug {
				output := string(out)
				fmt.Fprintf(os.Stderr, "ERROR: during removing darwin certs, error=%v\n", err)
				fmt.Printf("  Command ran: %q\n", strings.Join(cmd.Args, " "))
				fmt.Printf("  Output was: %s\n", output)
			}
			if perr := darwinPrivilegeError(cmd, err, out); perr != err {
				return perr
			}
			return fmt.Errorf("error marking cert %s as 'Never Trust' in system keychain, err=%w", removed[i].Subject, err)
		}
	}

	return nil
}

// splitDarwinAllowlist splits the system roots for allowlist. A root the
// allowlist matches is kept. A root it does not match is planned for removal
// unless it already has an unrestricted SSL deny in the admin or system
// trust settings for that same certificate, which is the state allowlist
// sets, so a second run has nothing to do.
// alreadyDenied lists the roots that are not allowlisted and already have
// the SSL deny. They are not planned or written, but they are still in the
// store, so a fingerprint that names one is not unmatched.
func splitDarwinAllowlist(roots []*x509.Certificate, denied darwinSSLDenials, al allowlist.Allowlist) (kept, removed, alreadyDenied []*x509.Certificate) {
	for _, c := range roots {
		switch {
		case al.Matches(c):
			kept = append(kept, c)
		case denied.sslDenied(c):
			// Already Never Trust for SSL.
			alreadyDenied = append(alreadyDenied, c)
		default:
			removed = append(removed, c)
		}
	}
	return kept, removed, alreadyDenied
}

// defaultCertTrustPolicy removes any extra trust policies from a cert and
// deletes it from the System keychain, which we use as an override.
func defaultCertTrustPolicy(certPath string, cert *x509.Certificate) error {
	// -r unspecified removes 'Always Trust' or 'Never Trust' from entry
	cmd, serr := file.SudoCommand("security", "add-trusted-cert", "-d", "-r", "unspecified", "-k", systemKeychain, certPath)
	if serr != nil {
		return serr
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		if perr := darwinPrivilegeError(cmd, err, out); perr != err {
			return perr
		}
		return fmt.Errorf("remove: error removing 'Never Trust' from cert %s, err=%w", cert.Subject, err)
	}

	fp := certutil.GetHexSHA1Fingerprint(*cert)
	cmd, serr = file.SudoCommand("security", "delete-certificate", "-Z", fp, systemKeychain)
	if serr != nil {
		return serr
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "Unable to delete certificate matching") {
			return nil // cert didn't exist
		}
		if perr := darwinPrivilegeError(cmd, err, out); perr != err {
			return perr
		}
		return fmt.Errorf("remove: error deleting cert %s from keychain, err=%w", cert.Subject, err)
	}
	return nil
}

// Some Apple roots are not picked up by the normal restore path, so restore
// re-adds these explicitly (see getAppleRootCertificates).
var appleRootFingerprints = []string{
	"b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024", // CN=Apple Root CA
	"c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050", // CN=Apple Root CA - G2
	"63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179", // CN=Apple Root CA - G3
	"0d83b611b648a1a75eb8558400795375cad92e264ed8e9d7a757c1f5ee2bb22d", // CN=Apple Root Certificate Authority
}

// apple root wraps a certificate and it's rendereed PEM contents in a file
type appleRoot struct {
	cert *x509.Certificate
	file string
}

func newAppleRoot(cert *x509.Certificate) *appleRoot {
	tmp, err := os.CreateTemp("", "apple-root")
	if err != nil {
		return nil
	}
	err = certutil.ToFile(tmp.Name(), []*x509.Certificate{cert})
	if err != nil {
		return nil
	}
	return &appleRoot{
		cert: cert,
		file: tmp.Name(),
	}
}

func (c *appleRoot) cleanup() error {
	return os.Remove(c.file)
}

// getAppleRootCertificates returns the known Apple roots so they can be explicitly restored along with
// anything from the system roots.
func getAppleRootCertificates() []*appleRoot {
	installed, err := readInstalledCerts(systemRootCertificates)
	if err != nil {
		if debug {
			fmt.Printf("store/darwin: failed to read apple root certs, err=%v\n", err)
		}
		return nil
	}

	var roots []*appleRoot
	for i := range installed {
		fp := certutil.GetHexSHA256Fingerprint(*installed[i])
		for j := range appleRootFingerprints {
			if fp == appleRootFingerprints[j] {
				roots = append(roots, newAppleRoot(installed[i]))
			}
		}
	}
	if len(roots) != len(appleRootFingerprints) {
		fmt.Fprintf(os.Stderr, "WARNING: only found %d/%d apple root certs\n", len(roots), len(appleRootFingerprints))
	}
	return roots
}

// resolveDarwinLoginBackupDir maps a restore path to the directory that holds
// login-keychain PEM exports (*.crt).
//
// where may be a backup timestamp directory (…/darwin/trustprune-backup-<UTC time>/) containing a
// login.keychain child, the login.keychain directory itself, or a flat
// directory of .crt files. Empty where is rejected; Restore fills it from
// GetLatestBackup first.
func resolveDarwinLoginBackupDir(where string) (string, error) {
	dir, _, _, err := resolveDarwinLoginBackup(where)
	return dir, err
}

// resolveDarwinLoginBackup is resolveDarwinLoginBackupDir plus the login
// keychain exports it read and checked, so restore can re-add exactly the
// exports that preflight validated.
func resolveDarwinLoginBackup(where string) (string, []darwinLoginExport, os.FileInfo, error) {
	if where == "" {
		return "", nil, nil, fmt.Errorf("restore: empty backup path")
	}
	st, err := os.Stat(where)
	if err != nil {
		return "", nil, nil, fmt.Errorf("restore: error stating backup path %s, err=%w", where, err)
	}
	if !st.IsDir() {
		return "", nil, nil, fmt.Errorf("restore: backup path %s is not a directory", where)
	}

	hasCrt := func(dir string, allowEmpty bool) ([]darwinLoginExport, bool, error) {
		st, err := os.Stat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("restore: error reading %s, err=%w", dir, err)
		}
		if !st.IsDir() {
			return nil, false, nil
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, false, fmt.Errorf("restore: error reading %s, err=%w", dir, err)
		}
		var exports []darwinLoginExport
		found := false
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			fp, ok := darwinBackupCertFingerprint(e.Name())
			if !ok {
				continue
			}
			path := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(path) //nolint:gosec // a file inside a trustprune backup directory
			if err != nil {
				return nil, false, fmt.Errorf("restore: error reading certs from %s, err=%w", path, err)
			}
			certs, err := certutil.ParsePEM(data)
			if err != nil {
				return nil, false, fmt.Errorf("restore: error reading certs from %s, err=%w", path, err)
			}
			if len(certs) == 0 {
				return nil, false, fmt.Errorf("restore: backup export %s contains no certificates", path)
			}
			matched := false
			for i := range certs {
				if certs[i] == nil {
					continue
				}
				if certutil.GetHexSHA256Fingerprint(*certs[i]) == fp {
					matched = true
					break
				}
			}
			if !matched {
				return nil, false, fmt.Errorf("restore: backup export %s fingerprint does not match filename", path)
			}
			exports = append(exports, darwinLoginExport{name: e.Name(), data: data})
			found = true
		}
		if found || allowEmpty {
			return exports, true, nil
		}
		return nil, false, nil
	}

	// Empty login.keychain/ is a valid backup (zero login certs exported);
	// Restore's re-add loop is then a no-op. Bad .crt files still error.
	//
	// Resolve the supplied directory before looking for its login.keychain
	// child, without cleaning it first. filepath.Join cleans the path, so
	// for a path such as alias/.. where alias is a symlink, joining
	// login.keychain would collapse alias/.. lexically and could select a
	// different backup. A path whose own name is login.keychain is not
	// resolved here, so restoring from <timestamp>/login.keychain keeps
	// <timestamp> as the directory that holds the admin trust record.
	selector := where
	if _, base := darwinRawSplit(where); base != "login.keychain" {
		resolved, err := filepath.EvalSymlinks(where)
		if err != nil {
			return "", nil, nil, fmt.Errorf("restore: error resolving backup path %s, err=%w", where, err)
		}
		selector = resolved
	}
	login := filepath.Join(selector, "login.keychain")
	// Record the identity of the resolved directory before reading the
	// login exports, so a replacement between the export read and the
	// identity capture is detected.
	selectorID, selectorErr := os.Stat(selector)
	// A login.keychain child that is a symlink can point into another
	// backup, so the exports would come from that backup while the admin
	// trust record comes from this one. Reject it. A login.keychain path
	// passed directly is still followed, and its parent stays the record
	// directory.
	var childID os.FileInfo
	childAbsent := false
	lst, err := os.Lstat(login)
	switch {
	case err == nil && lst.Mode()&os.ModeSymlink != 0:
		return "", nil, nil, fmt.Errorf("restore: login keychain backup %s is a symlink", login)
	case err == nil:
		childID = lst
	case os.IsNotExist(err):
		// Do not read through the child path: a symlink created there
		// after this check could point into another backup.
		childAbsent = true
	default:
		return "", nil, nil, fmt.Errorf("restore: error reading %s, err=%w", login, err)
	}
	darwinLoginBackupBeforeExportRead(login)
	var exports []darwinLoginExport
	ok := false
	if !childAbsent {
		exports, ok, err = hasCrt(login, true)
		if err != nil {
			return "", nil, nil, err
		}
	}
	if ok {
		// Return the child of the resolved directory. A path built from
		// the supplied spelling with filepath.Join is cleaned lexically,
		// so when where contains a symlink followed by ".." and that
		// child is itself a symlink, it can name another backup's
		// login.keychain, and the admin trust record would be read from
		// that other backup.
		if selectorErr != nil {
			return "", nil, nil, fmt.Errorf("restore: check backup directory %s: %w", selector, selectorErr)
		}
		darwinLoginBackupAfterExportRead(login)
		if childID != nil {
			lst, err := os.Lstat(login)
			if err != nil {
				return "", nil, nil, fmt.Errorf("restore: check login keychain backup %s: %w", login, err)
			}
			if lst.Mode()&os.ModeSymlink != 0 || !os.SameFile(childID, lst) {
				return "", nil, nil, fmt.Errorf("restore: login keychain backup %s was replaced while restore was reading it", login)
			}
		}
		return withDarwinBackupDirIdentity(where, login, exports, selectorID)
	}
	// where itself may be the login.keychain export dir (including empty).
	allowEmptyWhere := filepath.Base(where) == "login.keychain"
	// Pin where before reading its exports, so the exports and the admin
	// trust record lookup that follows come from the same backup even if
	// a symlink in where is retargeted between the two.
	pinned, err := pinDarwinLoginBackupDir(where)
	if err != nil {
		return "", nil, nil, err
	}
	// Record the identity of the backup directory that holds the admin
	// trust record before reading the login exports.
	pinnedID, err := statDarwinBackupRecordDir(where, pinned)
	if err != nil {
		return "", nil, nil, err
	}
	exports, ok, err = hasCrt(pinned, allowEmptyWhere)
	if err != nil {
		return "", nil, nil, err
	}
	if ok {
		darwinLoginBackupAfterExportRead(pinned)
		return withDarwinBackupDirIdentity(where, pinned, exports, pinnedID)
	}
	return "", nil, nil, fmt.Errorf("restore: no certificate backups found in %s", where)
}

// withDarwinBackupDirIdentity records the identity of the backup directory
// that holds the admin trust record for loginBackup, as it is when the login
// exports have just been read. Admin trust planning checks that the
// directory is still the same one after reading the record.
func withDarwinBackupDirIdentity(where, loginBackup string, exports []darwinLoginExport, before os.FileInfo) (string, []darwinLoginExport, os.FileInfo, error) {
	id, err := statDarwinBackupRecordDir(where, loginBackup)
	if err != nil {
		return "", nil, nil, err
	}
	if !os.SameFile(before, id) {
		return "", nil, nil, fmt.Errorf("restore: backup directory for %s was replaced while restore was reading it", loginBackup)
	}
	return loginBackup, exports, before, nil
}

// statDarwinBackupRecordDir stats the backup directory that holds the admin
// trust record for loginBackup.
func statDarwinBackupRecordDir(where, loginBackup string) (os.FileInfo, error) {
	dir, err := darwinAdminTrustRecordDir(where, loginBackup)
	if err != nil {
		return nil, err
	}
	id, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("restore: check backup directory %s: %w", dir, err)
	}
	return id, nil
}

// darwinLoginBackupAfterExportRead runs after the login exports are read and
// before the backup directory identity is checked again. Tests replace it to
// change the backup directory in that window.
var darwinLoginBackupAfterExportRead = func(string) {}

// darwinLoginBackupBeforeExportRead runs after the login.keychain child is
// checked and before its exports are read. Tests replace it to change the
// child in that window.
var darwinLoginBackupBeforeExportRead = func(string) {}

// pinDarwinLoginBackupDir returns the login keychain export directory where
// with symlinks resolved, except that a directory named login.keychain is
// not resolved itself: its parent is resolved instead, so the admin trust
// record stays in <timestamp> even when <timestamp>/login.keychain is a
// symlink to a directory with another name or to another backup.
func pinDarwinLoginBackupDir(where string) (string, error) {
	parent, base := darwinRawSplit(where)
	if base == "login.keychain" {
		if parent == "" {
			parent = "."
		}
		real, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return "", fmt.Errorf("restore: error resolving backup path %s, err=%w", parent, err)
		}
		return filepath.Join(real, "login.keychain"), nil
	}
	real, err := filepath.EvalSymlinks(where)
	if err != nil {
		return "", fmt.Errorf("restore: error resolving backup path %s, err=%w", where, err)
	}
	return real, nil
}

// darwinBackupCertFingerprint maps a backup export filename to the SHA-256
// fingerprint Backup wrote as `$fingerprint.crt`. Names that do not end in
// .crt are skipped.
func darwinBackupCertFingerprint(name string) (string, bool) {
	base := filepath.Base(name)
	if !strings.HasSuffix(base, ".crt") {
		return "", false
	}
	fp := strings.TrimSuffix(base, ".crt")
	if fp == "" {
		return "", false
	}
	return fp, true
}

// Restore puts back the admin trust settings recorded in the backup, then
// restores the login keychain from where (CLI --backup), or from the latest
// darwin backup when where is empty. where may be a backup timestamp
// directory (…/darwin/trustprune-backup-<UTC time>/) or the login.keychain
// directory that holds the exported PEM files.
//
// A backup that recorded admin-trust-settings.plist has those settings
// imported, which replaces the current admin trust settings. A backup that
// recorded admin-trust-settings.absent had no admin trust settings, so the
// admin trust settings are cleared. A backup with neither file was written
// before admin trust settings were recorded; for it, Restore keeps its older
// behavior and removes certificates marked "Never Trust" among the Apple
// system roots, which re-enables them for use by apps.
//
// The backup's login keychain exports and admin trust settings record are
// both checked before anything is changed.
func (s darwinStore) Restore(where string) error {
	if where == "" {
		var err error
		where, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if where == "" {
			return errNoBackup("darwin", darwinBackupDir)
		}
	}
	loginBackup, loginExports, backupDirID, err := resolveDarwinLoginBackup(where)
	if err != nil {
		return err
	}
	adminTrust, err := planDarwinAdminTrustRestore(where, loginBackup, backupDirID)
	if err != nil {
		return err
	}
	if DryRun() {
		details := []string{adminTrust.dryRunDetail()}
		details = append(details, fmt.Sprintf("re-add missing login keychain certs from %s", loginBackup))
		reportDryRun("restore", "darwin", systemKeychain, details...)
		return nil
	}

	if adminTrust.state == darwinAdminTrustNotRecorded {
		if err := darwinRestoreLegacyAdminTrust(); err != nil {
			return err
		}
	} else if err := adminTrust.apply(darwinAdminTrustImport); err != nil {
		if errors.Is(err, errDarwinAdminTrustDenied) {
			return restoreDarwinLoginAfterDeniedImport(loginBackup, loginExports, darwinRestoreLoginKeychain, err)
		}
		return err
	}

	return darwinRestoreLoginKeychain(loginBackup, loginExports)
}

// restoreDarwinLegacyAdminTrust removes "Never Trust" from Apple system
// roots, as restore did before admin trust settings were recorded.
func restoreDarwinLegacyAdminTrust() error {
	// Grab apple provided system root, this is our baseline
	roots, err := readInstalledCerts(systemRootCertificates)
	if err != nil {
		return fmt.Errorf("restore: error reading certs from %s, err=%w", systemRootCertificates, err)
	}

	// temp file for certs
	tmp, err := os.CreateTemp("", "restore-verify-cert")
	if err != nil {
		return fmt.Errorf("restore: error creating temp dir, err=%w", err)
	}
	defer os.Remove(tmp.Name())

	for i := range roots {
		err = certutil.ToFile(tmp.Name(), roots[i:i+1])
		if err != nil {
			return fmt.Errorf("restore: error writing cert %s to temp dir %s, err=%v", roots[i].Subject, tmp.Name(), err)
		}

		cmd := exec.Command("security", "verify-cert", "-p", "ssl", "-k", systemKeychain, "-c", tmp.Name())
		out, err := cmd.CombinedOutput()
		outStr := string(out)
		if err != nil {
			if strings.Contains(outStr, "kSecTrustResultDeny") {
				// Cert is actually untrusted, so let's restore trust and remove it from the System keychain
				if err := defaultCertTrustPolicy(tmp.Name(), roots[i]); err != nil {
					return err
				}
			} else if strings.Contains(outStr, "CSSMERR_TP_CERT_EXPIRED") {
				if debug {
					fmt.Printf("store/darwin: cert %s is expired\n", roots[i].Subject)
				}
				continue
			} else if strings.Contains(outStr, "Invalid Extended Key Usage") {
				if debug {
					fmt.Printf("store/darwin: cert %s isn't created for SSL signing\n", roots[i].Subject)
				}
				continue
			} else {
				if debug {
					fmt.Printf("store/darwin: cert %s ran into other issue with verify-cert: %s\n", roots[i].Subject, strings.TrimSpace(outStr))
				}
				return fmt.Errorf("restore: ran into other error with verify-cert for %s, err=%w", roots[i].Subject, err)
			}
		}
	}

	// Make sure apple roots are restored
	appleRoots := getAppleRootCertificates()
	for i := range appleRoots {
		root := appleRoots[i]
		err = defaultCertTrustPolicy(root.file, root.cert)
		if err != nil {
			return fmt.Errorf("restore: error restoring apple root %s, err=%w", root.cert.Subject, err)
		}
		if err := root.cleanup(); err != nil {
			return fmt.Errorf("restore: problem cleaning up apple root %s: %w", root.cert.Subject, err)
		}
	}
	return nil
}

// restoreDarwinLoginKeychainCerts re-adds certificates from the login
// keychain export directory dir (login.keychain/$sha256.crt exports) that
// are not already in the login keychain.
func restoreDarwinLoginKeychainCerts(dir string, exports []darwinLoginExport) error {
	if debug {
		fmt.Printf("store/darwin: Found backup dir at %s\n", dir)
	}

	alreadyInstalled, err := darwinReadLoginCerts(loginKeychainFile())
	if err != nil {
		return fmt.Errorf("restore: error getting login keychain certs, err=%w", err)
	}
	var alreadyInstalledFingerprints []string
	for i := range alreadyInstalled {
		alreadyInstalledFingerprints = append(alreadyInstalledFingerprints, certutil.GetHexSHA256Fingerprint(*alreadyInstalled[i]))
	}

	// Use the exports read during preflight rather than listing and
	// opening the backup directory again, so an export removed after
	// preflight is not skipped and one added after preflight is not
	// restored.
	s := darwinStore{}
	for i := range exports {
		fp, ok := darwinBackupCertFingerprint(exports[i].name)
		if !ok {
			continue
		}
		// For each export, grab the certs and find the one that matches the filename hash
		certs, err := certutil.ParsePEM(exports[i].data)
		if err != nil {
			return fmt.Errorf("restore: error reading certs from %s, err=%v", exports[i].name, err)
		}
		if len(certs) == 0 {
			if debug {
				fmt.Printf("store/darwin: no certificates found in backup file: %s\n", exports[i].name)
			}
			continue
		}
		// find cert whose fingerprint matches filename
		for j := range certs {
			if fp == certutil.GetHexSHA256Fingerprint(*certs[j]) { // found cert, now add if it's not already in keychain
				shouldAdd := true
				for k := range alreadyInstalledFingerprints {
					if fp == alreadyInstalledFingerprints[k] {
						shouldAdd = false
					}
				}
				if shouldAdd {
					err = s.Add(certs[j : j+1])
					if err != nil {
						return fmt.Errorf("restore: error adding cert %s to login keychain, err=%w", certs[j].Subject, err)
					}
				}
			}
		}
	}

	return nil
}

// darwinPrivilegeError adds the command and keychain path to a failed
// privileged security call in an unattended run. Other failures keep err.
func darwinPrivilegeError(cmd *exec.Cmd, err error, out []byte) error {
	if err == nil || !file.Unattended() {
		return err
	}
	ranSudo := len(cmd.Args) > 0 && filepath.Base(cmd.Args[0]) == "sudo"
	return file.PrivilegeFailure(file.PrivilegeTarget(systemKeychain), ranSudo, err, string(out))
}

// backupReusable reports whether an existing darwin backup may be reused by
// --if-changed and allowlist --backup. A backup that did not record the
// admin trust settings, such as one written before they were recorded, is
// not reused, so a fresh backup records them. A backup whose recorded admin
// trust settings differ from the live ones is not reused either.
func (s darwinStore) backupReusable(backup string) bool {
	return darwinAdminTrustBackupReusable(backup, darwinAdminTrustExport)
}

// restoreDarwinLoginAfterDeniedImport re-adds the login keychain
// certificates captured during preflight after the admin trust settings
// import was denied. It always returns an error so the partial restore is
// not reported as success.
func restoreDarwinLoginAfterDeniedImport(loginBackup string, exports []darwinLoginExport, restoreLogin func(string, []darwinLoginExport) error, denied error) error {
	// Retry the resolved export directory itself. restore --backup accepts
	// it whether it is a timestamp backup's login.keychain, a directly
	// supplied login.keychain symlink, or a flat directory of exports.
	retryPath := loginBackup
	if abs, err := filepath.Abs(loginBackup); err == nil {
		retryPath = abs
	}
	// restore --backup trims whitespace around its argument. A trailing
	// separator preserves whitespace that is part of the directory name.
	if strings.TrimRightFunc(retryPath, unicode.IsSpace) != retryPath {
		retryPath += string(os.PathSeparator)
	}
	quoted := "'" + strings.ReplaceAll(retryPath, "'", `'"'"'`) + "'"
	retry := "trustprune restore --backup " + quoted
	result := "partial restore: only login keychain certificates (user trust settings) were restored"
	loginErr := restoreLogin(loginBackup, exports)
	if loginErr != nil {
		result = "restore incomplete: restoring login keychain certificates (user trust settings) failed: " + strings.Join(strings.Fields(loginErr.Error()), " ")
	}
	// Do not wrap command exit errors: a wrapped *exec.ExitError satisfies
	// cli.ExitCoder and would change the CLI exit code and drop the ERROR: prefix.
	return fmt.Errorf("restore: %s; admin trust settings were NOT restored because importing them was denied (%s). To retry from the same backup, run %s as the same user with administrator authorization; if --no-escalate or --non-interactive prevented authorization, rerun without that option",
		result, strings.Join(strings.Fields(denied.Error()), " "), retry)
}
