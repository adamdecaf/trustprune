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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestStoreDarwin__SystemCertPool(t *testing.T) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		t.Fatalf("SystemCertPool: %v", err)
	}
	if pool == nil {
		t.Fatal("SystemCertPool returned nil pool")
	}
}

func TestStoreDarwin__Backup(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	s := platform()
	if err := s.Backup(); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	dir, err := getBackupDir(darwinBackupDir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d backup entries in %s, want 1", len(entries), dir)
	}

	latest, err := s.GetLatestBackup()
	if err != nil {
		t.Fatal(err)
	}
	if latest == "" {
		t.Fatal("GetLatestBackup returned empty path")
	}
	loginInfo, err := os.Stat(filepath.Join(latest, "login.keychain"))
	if err != nil {
		t.Fatalf("login.keychain backup dir missing: %v", err)
	}
	if !loginInfo.IsDir() {
		t.Fatalf("login.keychain backup is not a directory")
	}

	// Real security trust-settings-export -d must record either a non-empty
	// plist or the absent marker, never both and never neither.
	plistInfo, plistErr := os.Stat(filepath.Join(latest, darwinAdminTrustBackupName))
	_, absentErr := os.Stat(filepath.Join(latest, darwinAdminTrustAbsentName))
	hasPlist := plistErr == nil
	hasAbsent := absentErr == nil
	if hasPlist == hasAbsent {
		t.Fatalf("expected exactly one of %s (err=%v) or %s (err=%v)", darwinAdminTrustBackupName, plistErr, darwinAdminTrustAbsentName, absentErr)
	}
	if hasPlist && plistInfo.Size() == 0 {
		t.Fatalf("%s is empty", darwinAdminTrustBackupName)
	}
}

// There are various locations for certificates across OSX
// Mostly the Keychain groups the certificates (and trust policies)
// into a few groups
func TestStoreDarwin__locations(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("not on darwin based host")
	}

	paths := darwinKeychainPaths()

	count := 0

	for _, p := range paths {
		certs, err := readInstalledCerts(p)
		if err != nil {
			t.Errorf("%s - err=%v", p, err)
		}
		count += len(certs)

		if !debug {
			continue
		}

		// Debug info
		fmt.Printf("%d certs from %s\n", len(certs), p)
		out := make([]string, 0)
		for i := range certs {
			if certs[i].Subject.CommonName != "" {
				out = append(out, fmt.Sprintf("  Subject CN=%v", certs[i].Subject.CommonName))
				continue
			}
			if certs[i].Issuer.CommonName != "" {
				out = append(out, fmt.Sprintf("  Issuer CN=%v", certs[i].Issuer.CommonName))
				continue
			}
		}
		sort.Strings(out)
		fmt.Printf("%s\n", strings.Join(out, "\n"))
	}

	if count == 0 {
		t.Errorf("Didn't find any certs from all %d paths", len(paths))
	}
}

func TestParseDarwinTrustSettings(t *testing.T) {
	in := `Number of trusted certs = 2
Cert 0: Example Root
   Number of trust settings : 0
Cert 1: Denied CA
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : SSL
      Result Type           : kSecTrustSettingsResultDeny
`
	ts := darwinTrustSettings{}
	parseDarwinTrustSettings(in, &ts)
	if !ts.isTrusted("Example Root") {
		t.Fatal("Example Root should be trusted")
	}
	if !ts.isDenied("Denied CA") {
		t.Fatal("Denied CA should be denied")
	}
	if ts.isTrusted("Denied CA") {
		t.Fatal("Denied CA must not be trusted")
	}
}

func TestStoreDarwin__List(t *testing.T) {
	certs, err := platform().List(&ListOptions{Trusted: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) <= 10 {
		t.Errorf("expected more than 10 trusted platform certs, got %d", len(certs))
	}
}

func TestStoreDarwin__info(t *testing.T) {
	st := darwinStore{}
	info := st.GetInfo()
	if info == nil {
		t.Fatal("nil Info")
	}
	if info.Name == "" {
		t.Error("blank Name")
	}
	if info.Version == "" {
		t.Error("blank Version")
	}
}

// writeDarwinBackupCert writes a tiny self-signed ECDSA cert into dir as
// $fingerprint.crt (the Backup layout) and returns the fingerprint.
func writeDarwinBackupCert(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "darwin-backup-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	fp := certutil.GetHexSHA256Fingerprint(*cert)
	path := filepath.Join(dir, fp+".crt")
	if err := certutil.ToFile(path, []*x509.Certificate{cert}); err != nil {
		t.Fatal(err)
	}
	return fp
}

// resolvedDarwinTestPath returns path with symlinks resolved. A timestamp
// directory resolves to its login.keychain child under the resolved
// directory, which on macOS differs from the temp directory spelling
// because /var is a symlink to /private/var.
func resolvedDarwinTestPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func TestResolveDarwinLoginBackupDir(t *testing.T) {
	// Temp dirs only — never touch the live login/system keychain.
	root := t.TempDir()
	ts := filepath.Join(root, "darwin", "1700000000")
	login := filepath.Join(ts, "login.keychain")
	if err := os.MkdirAll(login, 0o700); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, login)

	got, err := resolveDarwinLoginBackupDir(ts)
	if err != nil {
		t.Fatalf("timestamp dir: %v", err)
	}
	if want := resolvedDarwinTestPath(t, login); got != want {
		t.Fatalf("timestamp dir: got %s want %s", got, want)
	}

	got, err = resolveDarwinLoginBackupDir(login)
	if err != nil {
		t.Fatalf("login.keychain dir: %v", err)
	}
	if want := resolvedDarwinTestPath(t, login); got != want {
		t.Fatalf("login.keychain dir: got %s want %s", got, login)
	}

	flat := t.TempDir()
	writeDarwinBackupCert(t, flat)
	got, err = resolveDarwinLoginBackupDir(flat)
	if err != nil {
		t.Fatalf("flat crt dir: %v", err)
	}
	if want := resolvedDarwinTestPath(t, flat); got != want {
		t.Fatalf("flat crt dir: got %s want %s", got, flat)
	}

	empty := t.TempDir()
	if _, err := resolveDarwinLoginBackupDir(empty); err == nil {
		t.Fatal("empty dir should error")
	}

	// Timestamp dir with an empty login.keychain/ child is a valid backup
	// (zero login certs); Restore's re-add loop is a no-op.
	emptyTS := filepath.Join(t.TempDir(), "darwin", "1700000002")
	emptyLogin := filepath.Join(emptyTS, "login.keychain")
	if err := os.MkdirAll(emptyLogin, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = resolveDarwinLoginBackupDir(emptyTS)
	if err != nil {
		t.Fatalf("empty login.keychain dir: %v", err)
	}
	if want := resolvedDarwinTestPath(t, emptyLogin); got != want {
		t.Fatalf("empty login.keychain dir: got %s want %s", got, want)
	}
	got, err = resolveDarwinLoginBackupDir(emptyLogin)
	if err != nil {
		t.Fatalf("empty login.keychain path: %v", err)
	}
	if want := resolvedDarwinTestPath(t, emptyLogin); got != want {
		t.Fatalf("empty login.keychain path: got %s want %s", got, emptyLogin)
	}

	filePath := filepath.Join(t.TempDir(), "not-a-dir.pem")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveDarwinLoginBackupDir(filePath); err == nil {
		t.Fatal("file path should error")
	}

	// login.keychain as a file (not a dir) must fall back to the parent when
	// the parent itself has .crt exports.
	mixed := t.TempDir()
	if err := os.WriteFile(filepath.Join(mixed, "login.keychain"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, mixed)
	got, err = resolveDarwinLoginBackupDir(mixed)
	if err != nil {
		t.Fatalf("login.keychain file fallback: %v", err)
	}
	if want := resolvedDarwinTestPath(t, mixed); got != want {
		t.Fatalf("login.keychain file fallback: got %s want %s", got, mixed)
	}

	junk := t.TempDir()
	if err := os.WriteFile(filepath.Join(junk, "deadbeef.crt"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveDarwinLoginBackupDir(junk); err == nil {
		t.Fatal("dir with only invalid deadbeef.crt should error")
	}

	// One valid export plus an empty sibling .crt must fail clearly, not
	// accept the directory on the first match.
	mixedValidAndJunk := t.TempDir()
	writeDarwinBackupCert(t, mixedValidAndJunk)
	fake := strings.Repeat("0", 64) + ".crt"
	if err := os.WriteFile(filepath.Join(mixedValidAndJunk, fake), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveDarwinLoginBackupDir(mixedValidAndJunk); err == nil {
		t.Fatal("dir with valid export and empty sibling .crt should error")
	}

	// A damaged login.keychain child must not be hidden by a valid export
	// sitting on the timestamp directory.
	tsDamaged := filepath.Join(t.TempDir(), "darwin", "1700000001")
	loginDamaged := filepath.Join(tsDamaged, "login.keychain")
	if err := os.MkdirAll(loginDamaged, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(loginDamaged, "deadbeef.crt"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, tsDamaged)
	if _, err := resolveDarwinLoginBackupDir(tsDamaged); err == nil {
		t.Fatal("damaged login.keychain should not fall through to parent")
	}
}

func TestDarwinRestore_DryRunHonorsWhere(t *testing.T) {
	login := filepath.Join(t.TempDir(), "login.keychain")
	if err := os.MkdirAll(login, 0o700); err != nil {
		t.Fatal(err)
	}
	writeDarwinBackupCert(t, login)

	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRun(true)
	t.Cleanup(func() {
		SetDryRun(false)
		SetDryRunOutput(nil)
	})

	s := darwinStore{}
	if err := s.Restore(login); err != nil {
		t.Fatalf("Restore dry-run: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, login) {
		t.Fatalf("dry-run should name where=%s, got %q", login, out)
	}
}

func TestDarwinBackupCertFingerprint(t *testing.T) {
	tests := []struct {
		name string
		in   string
		fp   string
		ok   bool
	}{
		{name: "strips .crt", in: "aabbccddeeff.crt", fp: "aabbccddeeff", ok: true},
		{name: "basename of path", in: filepath.Join("login.keychain", "deadbeef.crt"), fp: "deadbeef", ok: true},
		{name: "pem skipped", in: "aabbccddeeff.pem", ok: false},
		{name: "no suffix skipped", in: "aabbccddeeff", ok: false},
		{name: "directory name skipped", in: "login.keychain", ok: false},
		{name: "empty fingerprint skipped", in: ".crt", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := darwinBackupCertFingerprint(tt.in)
			if ok != tt.ok || got != tt.fp {
				t.Fatalf("darwinBackupCertFingerprint(%q)=(%q,%v) want (%q,%v)", tt.in, got, ok, tt.fp, tt.ok)
			}
		})
	}
}

func TestDarwinStore_AddReturnsErrorWhenSecurityFails(t *testing.T) {
	certs := extraExampleCert(t)
	var ran bool
	darwinAddTrustedCert = func(resultType, keychain, certPath string) ([]byte, error) {
		ran = true
		if resultType != "trustAsRoot" {
			t.Errorf("resultType=%s want trustAsRoot", resultType)
		}
		if keychain == "" || certPath == "" {
			t.Errorf("keychain=%q certPath=%q", keychain, certPath)
		}
		return []byte("SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.\n"), errors.New("exit status 1")
	}
	t.Cleanup(func() {
		darwinAddTrustedCert = runDarwinAddTrustedCert
	})

	err := darwinStore{}.Add(certs)
	if err == nil {
		t.Fatal("expected add to fail when security add-trusted-cert fails")
	}
	if !ran {
		t.Fatal("expected security add-trusted-cert to be invoked")
	}
	msg := err.Error()
	if !strings.Contains(msg, certs[0].Subject.String()) {
		t.Fatalf("error should name the certificate, got %q", msg)
	}
	if !strings.Contains(msg, "security add-trusted-cert") {
		t.Fatalf("error should name the command, got %q", msg)
	}
	if !strings.Contains(msg, "authorization was canceled") {
		t.Fatalf("error should include command output, got %q", msg)
	}
}

func TestDarwinStore_AddDryRunDoesNotRunSecurity(t *testing.T) {
	certs := extraExampleCert(t)
	darwinAddTrustedCert = func(string, string, string) ([]byte, error) {
		t.Fatal("dry-run should not run security")
		return nil, nil
	}
	t.Cleanup(func() {
		darwinAddTrustedCert = runDarwinAddTrustedCert
		SetDryRun(false)
		SetDryRunOutput(nil)
	})
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	SetDryRun(true)
	if err := (darwinStore{}).Add(certs); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "dry-run: would add") {
		t.Fatalf("want dry-run plan, got %q", out)
	}
	if strings.Contains(out, "already present") {
		t.Fatalf("dry-run should stay a would-add plan, got %q", out)
	}
}

func TestSplitDarwinAllowlist_SkipsDeniedRoots(t *testing.T) {
	mk := func(cn string) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	keep, trusted, denied := mk("Keep CA"), mk("Trusted CA"), mk("Denied CA")
	admin := darwinTrustPlist(darwinTrustEntry(denied, darwinSSLDenySetting))

	al := allowlist.FromCertificates([]*x509.Certificate{keep})
	kept, removed, _ := splitDarwinAllowlist([]*x509.Certificate{keep, trusted, denied}, darwinSSLDenials{admin: admin}, al)
	if len(kept) != 1 || kept[0] != keep {
		t.Fatalf("kept = %d certs, want the allowlisted root", len(kept))
	}
	if len(removed) != 1 || removed[0] != trusted {
		t.Fatalf("removed = %d certs, want only the root without a Never Trust setting", len(removed))
	}

	t.Run("S/MIME-only deny is still planned", func(t *testing.T) {
		admin := darwinTrustPlist(darwinTrustEntry(denied, darwinSMIMEDenySetting))
		_, removed, _ := splitDarwinAllowlist([]*x509.Certificate{keep, trusted, denied}, darwinSSLDenials{admin: admin}, al)
		if !containsCert(removed, denied) {
			t.Fatal("a root denied only for S/MIME must still be planned for the SSL deny")
		}
	})

	t.Run("same Common Name, different certificate", func(t *testing.T) {
		other := mk("Trusted CA")
		admin := darwinTrustPlist(darwinTrustEntry(other, darwinSSLDenySetting))
		_, removed, _ := splitDarwinAllowlist([]*x509.Certificate{keep, trusted}, darwinSSLDenials{admin: admin}, al)
		if !containsCert(removed, trusted) {
			t.Fatal("a deny for a different certificate with the same Common Name must not skip this root")
		}
	})

	t.Run("system deny counts, user-only deny does not", func(t *testing.T) {
		system := darwinTrustPlist(darwinTrustEntry(denied, darwinSSLDenySetting))
		_, removed, _ := splitDarwinAllowlist([]*x509.Certificate{denied}, darwinSSLDenials{system: system}, al)
		if len(removed) != 0 {
			t.Fatal("a system-domain SSL deny should be skipped")
		}
		// The user domain is never read, so a root with no admin or system
		// entry is planned.
		_, removed, _ = splitDarwinAllowlist([]*x509.Certificate{denied}, darwinSSLDenials{}, al)
		if len(removed) != 1 {
			t.Fatal("a root without an admin or system deny must be planned")
		}
	})

	t.Run("already denied roots are listed separately", func(t *testing.T) {
		admin := darwinTrustPlist(darwinTrustEntry(denied, darwinSSLDenySetting))
		_, removed, already := splitDarwinAllowlist([]*x509.Certificate{keep, trusted, denied}, darwinSSLDenials{admin: admin}, al)
		if len(already) != 1 || already[0] != denied || containsCert(removed, denied) {
			t.Fatalf("already denied = %d, removed = %d; want the denied root only in already denied", len(already), len(removed))
		}
	})

	t.Run("admin trust overrides a system deny", func(t *testing.T) {
		admin := darwinTrustPlist(darwinTrustEntry(denied, darwinSSLTrustSetting))
		system := darwinTrustPlist(darwinTrustEntry(denied, darwinSSLDenySetting))
		_, removed, _ := splitDarwinAllowlist([]*x509.Certificate{denied}, darwinSSLDenials{admin: admin, system: system}, al)
		if len(removed) != 1 {
			t.Fatal("an admin trust setting overrides the system deny, so the root must be planned")
		}
	})
}

func containsCert(certs []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range certs {
		if x == c {
			return true
		}
	}
	return false
}

const (
	darwinSSLPolicyData   = "KoZIhvdjZAED" // 1.2.840.113635.100.1.3
	darwinSMIMEPolicyData = "KoZIhvdjZAEI" // 1.2.840.113635.100.1.8

	darwinSSLDenySetting   = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSSLPolicyData + "</data><key>kSecTrustSettingsPolicyName</key><string>sslServer</string><key>kSecTrustSettingsResult</key><integer>3</integer></dict>"
	darwinSMIMEDenySetting = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSMIMEPolicyData + "</data><key>kSecTrustSettingsPolicyName</key><string>smime</string><key>kSecTrustSettingsResult</key><integer>3</integer></dict>"
	darwinSSLTrustSetting  = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSSLPolicyData + "</data><key>kSecTrustSettingsResult</key><integer>1</integer></dict>"
	darwinAnyDenySetting   = "<dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict>"
	darwinSSLClientDenySet = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSSLPolicyData + "</data><key>kSecTrustSettingsPolicyName</key><string>sslClient</string><key>kSecTrustSettingsResult</key><integer>3</integer></dict>"
	darwinSSLTrustNoResult = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSSLPolicyData + "</data></dict>"
	darwinSSLUnspecified   = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSSLPolicyData + "</data><key>kSecTrustSettingsResult</key><integer>4</integer></dict>"
	darwinHostSSLDenySet   = "<dict><key>kSecTrustSettingsPolicy</key><data>" + darwinSSLPolicyData + "</data><key>kSecTrustSettingsPolicyString</key><string>example.com</string><key>kSecTrustSettingsResult</key><integer>3</integer></dict>"
)

func darwinTrustEntry(c *x509.Certificate, settings ...string) string {
	return "<key>" + strings.ToUpper(certutil.GetHexSHA1Fingerprint(*c)) + "</key><dict><key>trustSettings</key><array>" + strings.Join(settings, "") + "</array></dict>"
}

func darwinTrustPlist(entries ...string) map[string]bool {
	body := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>trustList</key><dict>` + strings.Join(entries, "") + `</dict><key>trustVersion</key><integer>1</integer></dict></plist>`
	m, err := parseDarwinTrustSettingsPlist([]byte(body))
	if err != nil {
		panic(err)
	}
	return m
}

func TestParseDarwinTrustSettingsPlist(t *testing.T) {
	mk := func() *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Plist CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	sslDeny, smimeDeny, anyDeny, hostDeny, trust := mk(), mk(), mk(), mk(), mk()
	clientDeny, trustThenDeny, denyThenTrust, clientThenDeny := mk(), mk(), mk(), mk()
	unspecifiedThenDeny, denyThenUnspecified, smimeThenUnspecifiedDeny := mk(), mk(), mk()
	m := darwinTrustPlist(
		darwinTrustEntry(sslDeny, darwinSSLDenySetting),
		darwinTrustEntry(smimeDeny, darwinSMIMEDenySetting),
		darwinTrustEntry(anyDeny, darwinAnyDenySetting),
		darwinTrustEntry(hostDeny, darwinHostSSLDenySet),
		darwinTrustEntry(trust, darwinSSLTrustSetting),
		darwinTrustEntry(clientDeny, darwinSSLClientDenySet),
		darwinTrustEntry(trustThenDeny, darwinSSLTrustSetting, darwinAnyDenySetting),
		darwinTrustEntry(denyThenTrust, darwinSSLDenySetting, darwinSSLTrustSetting),
		darwinTrustEntry(clientThenDeny, darwinSSLClientDenySet, darwinSSLDenySetting),
		darwinTrustEntry(unspecifiedThenDeny, darwinSSLUnspecified, darwinAnyDenySetting),
		darwinTrustEntry(denyThenUnspecified, darwinSSLDenySetting, darwinSSLUnspecified),
		darwinTrustEntry(smimeThenUnspecifiedDeny, darwinSMIMEDenySetting, darwinSSLUnspecified, darwinAnyDenySetting),
	)
	d := darwinSSLDenials{admin: m}
	for _, tc := range []struct {
		name string
		c    *x509.Certificate
		want bool
	}{
		{"ssl deny", sslDeny, true},
		{"smime deny", smimeDeny, false},
		{"deny for every policy", anyDeny, true},
		{"ssl deny limited to a host", hostDeny, false},
		{"ssl trust", trust, false},
		{"sslClient deny", clientDeny, false},
		{"SSL trust before a deny", trustThenDeny, false},
		{"SSL deny before a trust", denyThenTrust, true},
		{"sslClient deny before an sslServer deny", clientThenDeny, true},
		{"SSL Unspecified before a deny", unspecifiedThenDeny, false},
		{"SSL deny before an Unspecified", denyThenUnspecified, true},
		{"S/MIME deny, then SSL Unspecified before a deny", smimeThenUnspecifiedDeny, false},
		{"no entry", mk(), false},
	} {
		if got := d.sslDenied(tc.c); got != tc.want {
			t.Errorf("%s: sslDenied = %v, want %v", tc.name, got, tc.want)
		}
	}
	if _, err := parseDarwinTrustSettingsPlist([]byte("not a plist")); err == nil {
		t.Error("garbage should not parse")
	}
}
