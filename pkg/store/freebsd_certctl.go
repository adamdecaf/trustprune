// Copyright 2018 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package store

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

// The FreeBSD platform store sits on certctl(8). certctl rehash scans every
// directory in its trusted path for trusted certificate files and every
// directory in its untrusted path for untrusted ones, then rebuilds the hash
// links in /etc/ssl/certs. A certificate is trusted unless an untrusted file
// holds the same certificate.
//
// The layout is picked from the release, because the paths and the scan
// rules differ:
//
//   - 13.x: the shell script, non-recursive, first certificate in each
//     *.pem/*.crt/*.cer file. Untrusted path is /usr/share/certs/blacklisted
//     and <localbase>/etc/ssl/blacklisted.
//   - 14.0–14.2: the same scan, but the untrusted path is
//     /usr/share/certs/untrusted, <localbase>/etc/ssl/untrusted, and
//     <localbase>/etc/ssl/blacklisted.
//   - 14.3 and later 14.x: still those 14 paths, but find(1) is recursive
//     and a file with several certificates is split and each is used.
//   - 15: the C rewrite. Different directories, every file name, every
//     certificate, recursive, and a bundle at /etc/ssl/cert.pem.
//
// certctl untrust <file> does not last on any of them: the next rehash
// forgets it unless the file also sits in an untrusted directory. So
// allowlist writes distrust files into an untrusted directory that rehash
// scans and then runs certctl rehash. Files under /usr/share/certs belong
// to the base system and are never written or deleted.
//
// On 13.x and 14.0–14.2, certctl rehash can exit nonzero after it finishes
// if the last trusted file was skipped as untrusted. rehashUnlessApplied
// treats that as success only when /etc/ssl/certs already has the expected
// certificates.
//
// The layout and logic live in this file with no build constraint so that
// unit tests run against fixture directories and a fake certctl on every
// OS. freebsd.go wires the real paths in on FreeBSD.

const freebsdBackupDir = "freebsd"

const (
	freebsdPublicDirPerms  os.FileMode = 0o755
	freebsdPublicFilePerms os.FileMode = 0o644

	// freebsdMinMajor and freebsdMaxMajor bound the releases with a known
	// certctl layout.
	freebsdMinMajor = 13
	freebsdMaxMajor = 15
)

// freebsdLayout holds every path the store touches.
type freebsdLayout struct {
	certctl string

	// trusted and untrusted mirror certctl TRUSTPATH and UNTRUSTPATH.
	trusted   []string
	untrusted []string

	// certDest is where certctl rehash writes hash links.
	certDest string

	// addDir receives certificates from add. It is in TRUSTPATH.
	addDir string

	// distrustDir receives distrust files from allowlist. It is in
	// UNTRUSTPATH.
	distrustDir string

	// recursive searches subdirectories (14.3+ and 15).
	// allCerts uses every certificate in a file (14.3+ and 15).
	// anyName reads files that are not named .pem/.crt/.cer (15).
	recursive bool
	allCerts  bool
	anyName   bool

	version  string
	needRoot bool

	// envErr is set when DESTDIR or DISTBASE would make certctl use
	// different paths than this layout.
	envErr error
}

func freebsdLayoutFor(localbase, version string) freebsdLayout {
	if localbase == "" {
		localbase = "/usr/local"
	}
	l := freebsdLayout{
		certctl: "/usr/sbin/certctl",
		trusted: []string{
			"/usr/share/certs/trusted",
			path.Join(localbase, "share/certs"),
			path.Join(localbase, "etc/ssl/certs"),
		},
		untrusted: []string{
			"/usr/share/certs/untrusted",
			path.Join(localbase, "etc/ssl/untrusted"),
			path.Join(localbase, "etc/ssl/blacklisted"),
		},
		certDest:    "/etc/ssl/certs",
		addDir:      path.Join(localbase, "share/certs"),
		distrustDir: path.Join(localbase, "etc/ssl/blacklisted"),
		version:     version,
		needRoot:    true,
	}
	major, minor := freebsdVersionParts(version)
	switch {
	case major == 13:
		l.untrusted = []string{
			"/usr/share/certs/blacklisted",
			path.Join(localbase, "etc/ssl/blacklisted"),
		}
	case major == 14 && minor >= 3:
		l.recursive = true
		l.allCerts = true
	case major >= 15:
		l.recursive = true
		l.allCerts = true
		l.anyName = true
		l.trusted = []string{
			"/usr/share/certs/trusted",
			path.Join(localbase, "share/certs/trusted"),
			path.Join(localbase, "share/certs"),
		}
		// /etc/ssl/blacklisted is the legacy directory 15 still reads.
		l.untrusted = []string{
			"/usr/share/certs/untrusted",
			path.Join(localbase, "share/certs/untrusted"),
			"/etc/ssl/blacklisted",
		}
		l.addDir = path.Join(localbase, "share/certs/trusted")
		l.distrustDir = path.Join(localbase, "share/certs/untrusted")
	}
	return l
}

// freebsdVersionParts parses "14.2-RELEASE-p3" into (14, 2). Unknown input is (0, 0).
func freebsdVersionParts(version string) (major, minor int) {
	version = strings.TrimSpace(version)
	if version == "" {
		return 0, 0
	}
	head, rest, ok := strings.Cut(version, ".")
	n, err := strconv.Atoi(head)
	if err != nil {
		return 0, 0
	}
	major = n
	if !ok {
		return major, 0
	}
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	if i == 0 {
		return major, 0
	}
	minor, err = strconv.Atoi(rest[:i])
	if err != nil {
		return major, 0
	}
	return major, minor
}

// freebsdMajor parses "14.2-RELEASE-p3" into 14. Unknown input is 0.
func freebsdMajor(version string) int {
	major, _ := freebsdVersionParts(version)
	return major
}

func splitColonPaths(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ":") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// freebsdLayoutFromEnv builds the layout for a release, then applies the
// same environment variables certctl reads so both sides use one configuration.
// DESTDIR and DISTBASE are refused: they rewrite every certctl path.
func freebsdLayoutFromEnv(localbase, version string, getenv func(string) string) (freebsdLayout, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := strings.TrimSpace(getenv("LOCALBASE")); v != "" {
		localbase = v
	}
	l := freebsdLayoutFor(localbase, version)
	if v := strings.TrimSpace(getenv("DESTDIR")); v != "" {
		l.envErr = fmt.Errorf("certctl DESTDIR is set to %s; unset DESTDIR and DISTBASE so trustprune and certctl use the same paths", v)
		return l, l.envErr
	}
	if v := strings.TrimSpace(getenv("DISTBASE")); v != "" {
		l.envErr = fmt.Errorf("certctl DISTBASE is set to %s; unset DESTDIR and DISTBASE so trustprune and certctl use the same paths", v)
		return l, l.envErr
	}
	if v := strings.TrimSpace(getenv("TRUSTPATH")); v != "" {
		l.trusted = splitColonPaths(v)
	}
	major, _ := freebsdVersionParts(version)
	switch {
	case major >= 14:
		if v := strings.TrimSpace(getenv("UNTRUSTPATH")); v != "" {
			l.untrusted = splitColonPaths(v)
		}
	default:
		if v := strings.TrimSpace(getenv("BLACKLISTPATH")); v != "" {
			l.untrusted = splitColonPaths(v)
		}
	}
	if v := strings.TrimSpace(getenv("TRUSTDESTDIR")); v != "" {
		l.certDest = v
	} else if v := strings.TrimSpace(getenv("CERTDESTDIR")); v != "" {
		l.certDest = v
	}
	return l, nil
}

func freebsdDirScanned(dir string, roots []string) bool {
	dir = filepath.Clean(dir)
	for _, r := range roots {
		r = filepath.Clean(r)
		if dir == r || strings.HasPrefix(dir, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

type freebsdStore struct {
	layout freebsdLayout

	// run executes certctl. Tests replace it. Nil runs the binary directly.
	run func(bin string, args ...string) ([]byte, error)
}

var (
	_ Store    = freebsdStore{}
	_ Lister   = freebsdStore{}
	_ Modifier = freebsdStore{}
	_ Saver    = freebsdStore{}
	_ Informer = freebsdStore{}

	freebsdGeteuid = os.Geteuid
)

func (s freebsdStore) GetInfo() *Info {
	return &Info{Name: "FreeBSD", Version: s.layout.version, Path: s.layout.certDest}
}

func (s freebsdStore) rehashCommand() string {
	return s.layout.certctl + " rehash"
}

func (s freebsdStore) checkSupported() error {
	if s.layout.envErr != nil {
		return s.layout.envErr
	}
	major, _ := freebsdVersionParts(s.layout.version)
	if major < freebsdMinMajor || major > freebsdMaxMajor {
		ver := strings.TrimSpace(s.layout.version)
		if ver == "" {
			ver = "unknown"
		}
		return fmt.Errorf("FreeBSD %s has a certctl layout trustprune does not know; FreeBSD 13, 14, and 15 are supported", ver)
	}
	return nil
}

// requireWrite checks what a live change needs: root, then certctl.
func (s freebsdStore) requireWrite(op string) error {
	if s.layout.needRoot && freebsdGeteuid() != 0 {
		return fmt.Errorf("need root to %s the FreeBSD trust store; re-run as root, for example: sudo trustprune %s", op, op)
	}
	if !file.Exists(s.layout.certctl) {
		return fmt.Errorf("certctl not found at %s (it ships with FreeBSD 12.2 and later); restore it, then run: %s", s.layout.certctl, s.rehashCommand())
	}
	switch op {
	case "add":
		if !freebsdDirScanned(s.layout.addDir, s.layout.trusted) {
			return fmt.Errorf("add directory %s is not in certctl's trusted path; include it in TRUSTPATH or unset TRUSTPATH", s.layout.addDir)
		}
	case "allowlist":
		if !freebsdDirScanned(s.layout.distrustDir, s.layout.untrusted) {
			return fmt.Errorf("distrust directory %s is not in certctl's untrusted path; include it in UNTRUSTPATH or unset UNTRUSTPATH", s.layout.distrustDir)
		}
	case "restore":
		if !freebsdDirScanned(s.layout.addDir, s.layout.trusted) || !freebsdDirScanned(s.layout.distrustDir, s.layout.untrusted) {
			return fmt.Errorf("the directories trustprune writes are not in certctl's current TRUSTPATH/UNTRUSTPATH; unset those overrides, then retry")
		}
	}
	return nil
}

func (s freebsdStore) rehash() error {
	run := s.run
	if run == nil {
		run = func(bin string, args ...string) ([]byte, error) {
			return exec.Command(bin, args...).CombinedOutput() // #nosec G204 -- bin is the fixed certctl path
		}
	}
	out, err := run(s.layout.certctl, "rehash")
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s failed: %w: %s", s.rehashCommand(), err, msg)
		}
		return fmt.Errorf("%s failed: %w", s.rehashCommand(), err)
	}
	return nil
}

// destFingerprints is the set of certificates currently in /etc/ssl/certs
// (or the configured dest). Used to tell a finished rehash that exited
// nonzero on 13.x/14.2 from a rehash that did not apply.
func isCertctlHashName(name string) bool {
	dot := strings.LastIndex(name, ".")
	if dot <= 0 || dot == len(name)-1 {
		return false
	}
	for _, c := range name[:dot] {
		hex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !hex {
			return false
		}
	}
	for _, c := range name[dot+1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (s freebsdStore) destFingerprints() (map[string]struct{}, error) {
	files, err := scanCertDir(s.layout.certDest, freebsdLayout{anyName: true, allCerts: true}, map[string]struct{}{})
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{})
	for _, f := range files {
		if !isCertctlHashName(filepath.Base(f.path)) {
			continue
		}
		out[certutil.GetHexSHA256Fingerprint(*f.cert)] = struct{}{}
	}
	return out, nil
}

func (s freebsdStore) destHasExpected(added, removed []*x509.Certificate) bool {
	if len(added) == 0 && len(removed) == 0 {
		return false
	}
	if _, err := os.Stat(s.layout.certDest); err != nil {
		return false
	}
	fps, err := s.destFingerprints()
	if err != nil {
		return false
	}
	for _, c := range added {
		if _, ok := fps[certutil.GetHexSHA256Fingerprint(*c)]; !ok {
			return false
		}
	}
	for _, c := range removed {
		if _, ok := fps[certutil.GetHexSHA256Fingerprint(*c)]; ok {
			return false
		}
	}
	return true
}

func (s freebsdStore) destMatches(want []*x509.Certificate) bool {
	if _, err := os.Stat(s.layout.certDest); err != nil {
		return false
	}
	fps, err := s.destFingerprints()
	if err != nil {
		return false
	}
	wantSet := make(map[string]struct{}, len(want))
	for _, c := range want {
		wantSet[certutil.GetHexSHA256Fingerprint(*c)] = struct{}{}
	}
	if len(fps) != len(wantSet) {
		return false
	}
	for fp := range wantSet {
		if _, ok := fps[fp]; !ok {
			return false
		}
	}
	return true
}

// rehashUnlessApplied runs certctl rehash. A nonzero exit is success when
// the destination already contains added and no longer contains removed,
// which is how 13.x and 14.0–14.2 report a skipped untrusted certificate.
func certctlStartError(err error) bool {
	if err == nil {
		return false
	}
	var exit *exec.ExitError
	return !errors.As(err, &exit)
}

// legacySkipExit is the 13.x and 14.0–14.2 script, which can exit 1 after
// a finished rehash when the last trusted file was skipped as untrusted.
func (l freebsdLayout) legacySkipExit() bool {
	major, minor := freebsdVersionParts(l.version)
	return major == 13 || (major == 14 && minor < 3)
}

func certctlExitCode(err error) (int, bool) {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return 0, false
	}
	code := exit.ExitCode()
	if code < 0 { // killed by a signal
		return code, false
	}
	return code, true
}

func (s freebsdStore) legacySkipAccepted(err error) bool {
	code, ran := certctlExitCode(err)
	return ran && code == 1 && s.layout.legacySkipExit()
}

func (s freebsdStore) rehashUnlessApplied(added, removed []*x509.Certificate) error {
	err := s.rehash()
	if err == nil {
		return nil
	}
	if s.legacySkipAccepted(err) && s.destHasExpected(added, removed) {
		return nil
	}
	return err
}

// repairRehash runs certctl rehash after a failed change was undone, so
// /etc/ssl/certs can be rebuilt from the restored inputs.
func (s freebsdStore) repairRehash(cause error, undone string) error {
	if err := s.rehash(); err != nil {
		return fmt.Errorf("%w (%s, but %s also failed: %w)", cause, undone, s.rehashCommand(), err)
	}
	return fmt.Errorf("%w (%s, and ran %s to rebuild the hash links)", cause, undone, s.rehashCommand())
}

type freebsdCertFile struct {
	path string
	cert *x509.Certificate
}

var freebsdCertExts = map[string]bool{".pem": true, ".crt": true, ".cer": true}

// scanCertFiles reads the certificates certctl would read from dirs, using
// the layout's scan rules. Missing directories and files that hold no
// certificate are skipped. Symlink cycles are detected by resolved path.
func scanCertFiles(dirs []string, l freebsdLayout) ([]freebsdCertFile, error) {
	visited := make(map[string]struct{})
	var out []freebsdCertFile
	for _, dir := range dirs {
		found, err := scanCertDir(dir, l, visited)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func scanCertDir(dir string, l freebsdLayout, visited map[string]struct{}) ([]freebsdCertFile, error) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		real = filepath.Clean(dir)
	}
	if _, ok := visited[real]; ok {
		return nil, nil
	}
	visited[real] = struct{}{}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []freebsdCertFile
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		st, err := os.Stat(path) // follows symlinks, like certctl
		if err != nil {
			continue
		}
		if st.IsDir() {
			if l.recursive {
				sub, err := scanCertDir(path, l, visited)
				if err != nil {
					return nil, err
				}
				out = append(out, sub...)
			}
			continue
		}
		if !st.Mode().IsRegular() {
			continue
		}
		if !l.anyName && !freebsdCertExts[strings.ToLower(filepath.Ext(e.Name()))] {
			continue
		}
		bs, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		certs, err := certutil.Decode(bs)
		if err != nil || len(certs) == 0 {
			if debug {
				fmt.Printf("store/freebsd: skipping %s: no certificate\n", path)
			}
			continue
		}
		if !l.allCerts {
			certs = certs[:1]
		}
		for _, c := range certs {
			if c != nil {
				out = append(out, freebsdCertFile{path: path, cert: c})
			}
		}
	}
	return out, nil
}

// untrustedFiles maps a certificate SHA-256 to the untrusted file holding it.
func (s freebsdStore) untrustedFiles() (map[string]string, error) {
	files, err := scanCertFiles(s.layout.untrusted, s.layout)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(files))
	for _, f := range files {
		fp := certutil.GetHexSHA256Fingerprint(*f.cert)
		if _, ok := out[fp]; !ok {
			out[fp] = f.path
		}
	}
	return out, nil
}

// List returns the certificates certctl trusts: those in the trusted
// directories, minus any that an untrusted file also holds. It does not
// read /etc/ssl/cert.pem, which other tools or other releases manage.
func (s freebsdStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	if err := s.checkSupported(); err != nil {
		return nil, err
	}
	untrusted, err := s.untrustedFiles()
	if err != nil {
		return nil, err
	}
	files, err := scanCertFiles(s.layout.trusted, s.layout)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(files))
	var out []*x509.Certificate
	for _, f := range files {
		fp := certutil.GetHexSHA256Fingerprint(*f.cert)
		if _, ok := untrusted[fp]; ok {
			continue
		}
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, f.cert)
	}
	return out, nil
}

// writeCerts writes each certificate as <sha256>.crt under dir and returns
// the files it created, so a failed run can remove them.
func writeFreebsdCerts(dir string, certs []*x509.Certificate) ([]string, error) {
	if err := os.MkdirAll(dir, freebsdPublicDirPerms); err != nil { //nolint:gosec // G301: system CA directories are world-readable by design
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	var created []string
	for i := range certs {
		path := filepath.Join(dir, certutil.GetHexSHA256Fingerprint(*certs[i])+".crt")
		if _, err := os.Stat(path); err == nil {
			bs, err := os.ReadFile(path)
			if err != nil {
				return created, err
			}
			existing, decErr := certutil.Decode(bs)
			if decErr == nil && len(existing) > 0 && existing[0] != nil &&
				certutil.GetHexSHA256Fingerprint(*existing[0]) == certutil.GetHexSHA256Fingerprint(*certs[i]) {
				continue
			}
			return created, fmt.Errorf("refusing to overwrite %s: it already holds a different certificate", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return created, err
		}
		pem, err := certutil.EncodePEMEntries([]certutil.PEMEntry{{Cert: certs[i]}})
		if err != nil {
			return created, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, freebsdPublicFilePerms) //nolint:gosec // G302: system CA files are world-readable by design
		if err != nil {
			return created, err
		}
		_, werr := f.Write(pem)
		cerr := f.Close()
		if werr != nil {
			_ = os.Remove(path)
			return created, werr
		}
		if cerr != nil {
			_ = os.Remove(path)
			return created, cerr
		}
		created = append(created, path)
	}
	return created, nil
}

// writeAndRehash writes certs into dir, runs certctl rehash, and removes
// the files it created when either step fails, so a retry starts clean
// instead of finding files that never made it into the hash links.
// added and removed are the certificates that should appear or disappear
// in /etc/ssl/certs after a successful rehash.
func (s freebsdStore) writeAndRehash(dir string, certs, added, removed []*x509.Certificate) error {
	created, err := writeFreebsdCerts(dir, certs)
	if err == nil {
		err = s.rehashUnlessApplied(added, removed)
	}
	if err == nil {
		return nil
	}
	for _, p := range created {
		_ = os.Remove(p)
	}
	undone := "removed the files this run wrote"
	if len(created) == 0 {
		undone = "wrote no new files"
	}
	return s.repairRehash(err, undone)
}

func (s freebsdStore) Add(certs []*x509.Certificate) error {
	if err := s.checkSupported(); err != nil {
		return err
	}
	existing, err := s.List(nil)
	if err != nil {
		return err
	}
	add, present := partitionNewCerts(existing, certs)

	// A certificate an untrusted file holds is skipped by certctl rehash,
	// so writing it would report success and change nothing.
	untrusted, err := s.untrustedFiles()
	if err != nil {
		return err
	}
	for _, c := range add {
		if path, ok := untrusted[certutil.GetHexSHA256Fingerprint(*c)]; ok {
			return fmt.Errorf("add: %s is untrusted by %s and certctl skips it; remove that file, then run: %s", formatCertLine(c), path, s.rehashCommand())
		}
	}

	if DryRun() {
		extras := []string{fmt.Sprintf("add directory %s", s.layout.addDir)}
		if len(add) > 0 {
			extras = append(extras, "then run "+s.rehashCommand())
		}
		reportDryRunAdd("freebsd", s.layout.certDest, add, present, extras...)
		return nil
	}
	reportAlreadyPresent(present)
	if len(add) == 0 {
		return nil
	}
	if err := s.requireWrite("add"); err != nil {
		return err
	}
	return s.writeAndRehash(s.layout.addDir, add, add, nil)
}

// Remove distrusts every certificate the allowlist does not match.
func (s freebsdStore) Remove(al allowlist.Allowlist) error {
	if err := s.checkSupported(); err != nil {
		return err
	}
	certs, err := s.List(nil)
	if err != nil {
		return err
	}
	var kept, removed []*x509.Certificate
	for i := range certs {
		if al.Matches(certs[i]) {
			kept = append(kept, certs[i])
			continue
		}
		removed = append(removed, certs[i])
	}
	extras := []string{
		fmt.Sprintf("distrust directory %s", s.layout.distrustDir),
		"then run " + s.rehashCommand(),
	}
	if finishAllowlist(al, "freebsd", s.layout.certDest, kept, removed, nil, extras, reportDryRunCertDetails("remove", removed)) {
		return nil
	}
	if len(removed) == 0 {
		return nil
	}
	if err := s.requireWrite("allowlist"); err != nil {
		return err
	}
	return s.writeAndRehash(s.layout.distrustDir, removed, kept, removed)
}

// managedDirs are the directories trustprune writes, as backup
// name and live path. Base system directories are never in this list.
// backupTrustEntries hashes the certificates certctl trusts, every untrusted
// entry (a distrust file restore would bring back, whether or not the
// certificate is in a trusted directory now), and the bytes of the managed
// directories Backup copies.
func (s freebsdStore) backupTrustEntries() ([]backupTrustEntry, error) {
	trusted, err := s.List(nil)
	if err != nil {
		return nil, err
	}
	out := make([]backupTrustEntry, 0, len(trusted))
	for _, c := range trusted {
		out = append(out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: "trusted"})
	}
	untrusted, err := s.untrustedFiles()
	if err != nil {
		return nil, err
	}
	for fp := range untrusted {
		out = append(out, backupTrustEntry{fingerprint: fp, state: "distrusted"})
	}
	for _, m := range s.managedDirs() {
		name := m.name
		copied, err := treeTrustEntries(m.dir, name, true, true, func(string) string { return "copied:" + name })
		if err != nil {
			return nil, err
		}
		out = append(out, markUncounted(copied)...)
	}
	return out, nil
}

func (s freebsdStore) managedDirs() []struct{ name, dir string } {
	return []struct{ name, dir string }{
		{"trusted", s.layout.addDir},
		{"untrusted", s.layout.distrustDir},
	}
}

const freebsdBackupComplete = "complete"

// Backup copies the directories trustprune writes into
// ~/.trustprune/freebsd/<unix-second>/{trusted,untrusted}. A directory that
// does not exist yet is recorded as empty so restore can return to it.
// The snapshot is only selected for restore after a complete marker is written.
func (s freebsdStore) Backup() error {
	if DryRun() {
		var details []string
		for _, m := range s.managedDirs() {
			details = append(details, fmt.Sprintf("mirror %s into %s/%s/<timestamp>/%s", m.dir, backupParentDisplay(), freebsdBackupDir, m.name))
			names, err := listDirFilesRecursive(m.dir)
			if err != nil {
				return err
			}
			for _, n := range names {
				details = append(details, fmt.Sprintf("include %s", filepath.Join(m.dir, n)))
			}
		}
		reportDryRun("backup", "freebsd", s.layout.certDest, details...)
		return nil
	}
	parent, err := getBackupDir(freebsdBackupDir)
	if err != nil {
		return err
	}
	dir, err := mkdirExclusiveTimestamp(parent)
	if err != nil {
		return err
	}
	for _, m := range s.managedDirs() {
		dst := filepath.Join(dir, m.name)
		st, err := os.Stat(m.dir)
		switch {
		case err == nil && st.IsDir():
			err = copyManagedDir(m.dir, dst)
		case err == nil:
			_ = os.RemoveAll(dir)
			return fmt.Errorf("backup: %s is not a directory", m.dir)
		case errors.Is(err, os.ErrNotExist):
			err = os.MkdirAll(dst, freebsdPublicDirPerms) //nolint:gosec // G301: backup of public CA directories
		default:
			_ = os.RemoveAll(dir)
			return fmt.Errorf("backup: stat %s: %w", m.dir, err)
		}
		if err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
	}
	marker := filepath.Join(dir, freebsdBackupComplete)
	if err := os.WriteFile(marker, []byte("ok\n"), freebsdPublicFilePerms); err != nil { //nolint:gosec // G306: backup marker is not secret
		_ = os.RemoveAll(dir)
		return err
	}
	return nil
}

func (s freebsdStore) GetLatestBackup() (string, error) {
	dir, err := latestCompleteFreebsdBackup()
	if err != nil {
		return "", fmt.Errorf("getLatestBackup: error getting freebsd backup directory, err=%w", err)
	}
	return dir, nil
}

func latestCompleteFreebsdBackup() (string, error) {
	uhome := file.HomeDir()
	if uhome == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	roots := []string{filepath.Join(primaryBackupParent(uhome), freebsdBackupDir)}
	if lp := legacyBackupParent(uhome); lp != "" {
		roots = append(roots, filepath.Join(lp, freebsdBackupDir))
	}
	var best string
	var bestTS int64
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			ts, ok := backupNameKey(e.Name())
			if !ok || ts < bestTS {
				continue
			}
			dir := filepath.Join(root, e.Name())
			if err := checkFreebsdBackup(dir); err != nil {
				continue
			}
			bestTS = ts
			best = dir
		}
	}
	return best, nil
}

func checkFreebsdBackup(dir string) error {
	st, err := os.Stat(filepath.Join(dir, freebsdBackupComplete))
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("restore source %s is not a freebsd backup (missing %s); run trustprune backup first", dir, freebsdBackupComplete)
	}
	for _, name := range []string{"trusted", "untrusted"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !st.IsDir() {
			return fmt.Errorf("restore source %s is not a freebsd backup (missing %s/); run trustprune backup first", dir, name)
		}
	}
	return nil
}

func listDirFilesRecursive(dir string) ([]string, error) {
	var names []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			rel = path
		}
		names = append(names, rel)
		return nil
	})
	return names, err
}

// copyManagedDir copies a managed CA directory into a backup. File
// symlinks are stored as the certificate content they point to, so a
// later restore does not depend on an external path. Directory symlinks
// are refused.
func copyManagedDir(src, dst string) error {
	return copyManagedTree(src, dst, make(map[string]struct{}))
}

func copyManagedTree(src, dst string, visited map[string]struct{}) error {
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		return fmt.Errorf("backup: resolve %s: %w", src, err)
	}
	if _, ok := visited[real]; ok {
		return fmt.Errorf("backup: symlink cycle at %s", src)
	}
	visited[real] = struct{}{}

	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("backup: %s is not a directory", src)
	}
	if err := os.MkdirAll(dst, st.Mode()); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		info, err := os.Lstat(sp)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Stat(sp)
			if err != nil {
				return fmt.Errorf("backup: dangling symlink %s: %w", sp, err)
			}
			if target.IsDir() {
				return fmt.Errorf("backup refuses to follow directory symlink %s; replace it with a real directory", sp)
			}
			if err := file.CopyFile(sp, dp); err != nil { // CopyFile reads through the symlink
				return err
			}
			continue
		}
		if info.IsDir() {
			if err := copyManagedTree(sp, dp, visited); err != nil {
				return err
			}
			continue
		}
		if err := file.CopyFile(sp, dp); err != nil {
			return err
		}
	}
	return nil
}

type freebsdRestoreDir struct {
	src, live, tmp, aside, failed   string
	liveExists, movedAside, swapped bool
}

// scratchPath names a sibling of a managed directory for restore to stage
// in. certctl searches the directories it reads, so when the scan is
// recursive the scratch path is placed outside every scanned tree.
func (l freebsdLayout) scratchPath(live, kind string) string {
	parent := filepath.Dir(live)
	if l.recursive {
		for freebsdDirScanned(parent, l.trusted) || freebsdDirScanned(parent, l.untrusted) {
			next := filepath.Dir(parent)
			if next == parent {
				break
			}
			parent = next
		}
	}
	return filepath.Join(parent, "."+filepath.Base(live)+".trustprune-"+kind)
}

func (d *freebsdRestoreDir) undo() error {
	if d.swapped {
		failed := d.failed
		_ = os.RemoveAll(failed)
		if err := renameDir(d.live, failed); err != nil {
			return err
		}
		if d.liveExists {
			if err := renameDir(d.aside, d.live); err != nil {
				_ = renameDir(failed, d.live)
				return fmt.Errorf("previous directory is still at %s: %w", d.aside, err)
			}
		}
		d.swapped = false
		d.movedAside = false
		return os.RemoveAll(failed)
	}
	if d.movedAside {
		if _, err := os.Lstat(d.live); err == nil {
			_ = os.RemoveAll(d.failed)
			if err := renameDir(d.live, d.failed); err != nil {
				return fmt.Errorf("the previous directory is still at %s and %s could not be moved aside: %w", d.aside, d.live, err)
			}
		}
		if err := renameDir(d.aside, d.live); err != nil {
			return fmt.Errorf("the previous directory is still at %s and could not be moved back to %s: %w", d.aside, d.live, err)
		}
		d.movedAside = false
	}
	return nil
}

// Restore returns the directories trustprune writes to a backup, then
// rehashes. It refuses before writing anything when no backup exists.
func (s freebsdStore) Restore(where string) error {
	if err := s.checkSupported(); err != nil {
		return err
	}
	dir := where
	if dir == "" {
		latest, err := s.GetLatestBackup()
		if err != nil {
			return err
		}
		if latest == "" {
			return errNoBackup("freebsd", freebsdBackupDir)
		}
		dir = latest
	}
	if err := checkFreebsdBackup(dir); err != nil {
		return err
	}

	managed := s.managedDirs()
	if DryRun() {
		var details []string
		for _, m := range managed {
			names, err := listDirFilesRecursive(filepath.Join(dir, m.name))
			if err != nil {
				return err
			}
			details = append(details, restoreFileDetails(filepath.Join(dir, m.name), m.dir, names)...)
		}
		details = append(details, "then run "+s.rehashCommand())
		reportDryRun("restore", "freebsd", s.layout.certDest, details...)
		return nil
	}
	if err := s.requireWrite("restore"); err != nil {
		return err
	}

	var dirs []*freebsdRestoreDir
	cleanTmp := func() {
		for _, d := range dirs {
			_ = os.RemoveAll(d.tmp)
		}
	}
	// Stage every copy first so a failed copy leaves the live state alone.
	for _, m := range managed {
		_, statErr := os.Stat(m.dir)
		d := &freebsdRestoreDir{
			src:        filepath.Join(dir, m.name),
			live:       m.dir,
			tmp:        s.layout.scratchPath(m.dir, "tmp"),
			aside:      s.layout.scratchPath(m.dir, "old"),
			failed:     s.layout.scratchPath(m.dir, "failed"),
			liveExists: statErr == nil,
		}
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("restore: stat %s: %w", m.dir, statErr)
		}
		dirs = append(dirs, d)
		if err := os.MkdirAll(filepath.Dir(d.live), freebsdPublicDirPerms); err != nil { //nolint:gosec // G301: parent of a public CA directory
			cleanTmp()
			return err
		}
		if err := os.RemoveAll(d.tmp); err != nil {
			cleanTmp()
			return err
		}
		if err := file.MirrorDir(d.src, d.tmp); err != nil {
			cleanTmp()
			return err
		}
	}

	rollback := func(cause error) error {
		var errs []error
		for i := len(dirs) - 1; i >= 0; i-- {
			if err := dirs[i].undo(); err != nil {
				errs = append(errs, err)
			}
		}
		cleanTmp()
		if len(errs) > 0 {
			return fmt.Errorf("%w (rollback incomplete: %w)", cause, errors.Join(errs...))
		}
		return cause
	}
	for _, d := range dirs {
		if d.liveExists {
			if err := os.RemoveAll(d.aside); err != nil {
				return rollback(err)
			}
			if err := renameAside(d.live, d.aside); err != nil {
				return rollback(err)
			}
			d.movedAside = true
		}
		if err := renameDir(d.tmp, d.live); err != nil {
			return rollback(err)
		}
		d.swapped = true
	}
	// After the swap, List is the expected destination set.
	expected, err := s.List(nil)
	if err != nil {
		return s.repairRehash(rollback(err), "restored the previous directories")
	}
	if err := s.rehash(); err != nil {
		if !s.legacySkipAccepted(err) || !s.destMatches(expected) {
			rolled := rollback(err)
			return s.repairRehash(rolled, "restored the previous directories")
		}
	}
	for _, d := range dirs {
		if d.liveExists {
			if err := os.RemoveAll(d.aside); err != nil {
				fmt.Printf("store/freebsd: warning: could not fully remove %s after restore: %v\n", d.aside, err)
			}
		}
	}
	return nil
}

// detectFreebsd reports the store as found when certctl or one of its
// trusted directories exists.
func detectFreebsd(l freebsdLayout, name string) Status {
	s := Status{Name: name}
	found := file.Exists(l.certctl)
	for _, d := range l.trusted {
		if file.Exists(d) {
			found = true
		}
	}
	if found {
		s.Found = true
		s.Path = l.certDest
	}
	return s
}
