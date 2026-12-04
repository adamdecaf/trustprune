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
	"path/filepath"
	"strconv"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

// The FreeBSD platform store sits on certctl(8), which FreeBSD 13 and 14
// ship as a shell script. certctl rehash scans every directory in
// TRUSTPATH for trusted certificate files and every directory in
// UNTRUSTPATH for untrusted ones, then rebuilds the hash links in
// /etc/ssl/certs. A certificate is trusted unless an untrusted file holds
// the same certificate.
//
// certctl untrust <file> only links the file into /etc/ssl/untrusted, and
// the next rehash deletes that link unless the file also sits in an
// UNTRUSTPATH directory. So allowlist writes distrust files into
// <localbase>/etc/ssl/blacklisted (scanned by 13.x and by 14.x, which also
// reads .../untrusted) and runs certctl rehash. Files under /usr/share/certs
// belong to the base system and are never written or deleted.
//
// The layout and logic live in this file with no build constraint so that
// unit tests run against fixture directories and a fake certctl on every
// OS. freebsd.go wires the real paths in on FreeBSD.

const freebsdBackupDir = "freebsd"

const (
	freebsdPublicDirPerms  os.FileMode = 0o755
	freebsdPublicFilePerms os.FileMode = 0o644

	// freebsdMaxMajor is the newest FreeBSD major release with the layout
	// below. FreeBSD 15 moved the untrusted directory, copies certificates
	// instead of linking them, and writes a bundle.
	freebsdMaxMajor = 14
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
	// UNTRUSTPATH on every supported release.
	distrustDir string

	version  string
	needRoot bool
}

func freebsdLayoutFor(localbase, version string) freebsdLayout {
	if localbase == "" {
		localbase = "/usr/local"
	}
	return freebsdLayout{
		certctl: "/usr/sbin/certctl",
		trusted: []string{
			"/usr/share/certs/trusted",
			filepath.Join(localbase, "share/certs"),
			filepath.Join(localbase, "etc/ssl/certs"),
		},
		untrusted: []string{
			"/usr/share/certs/untrusted",
			"/usr/share/certs/blacklisted",
			filepath.Join(localbase, "etc/ssl/untrusted"),
			filepath.Join(localbase, "etc/ssl/blacklisted"),
		},
		certDest:    "/etc/ssl/certs",
		addDir:      filepath.Join(localbase, "share/certs"),
		distrustDir: filepath.Join(localbase, "etc/ssl/blacklisted"),
		version:     version,
		needRoot:    true,
	}
}

// freebsdMajor parses "14.2-RELEASE-p3" into 14. Unknown input is 0.
func freebsdMajor(version string) int {
	head, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	n, err := strconv.Atoi(head)
	if err != nil {
		return 0
	}
	return n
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
	if major := freebsdMajor(s.layout.version); major > freebsdMaxMajor {
		return fmt.Errorf("FreeBSD %s uses a newer certctl layout than trustprune supports; FreeBSD 13 and 14 are supported", s.layout.version)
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

type freebsdCertFile struct {
	path string
	cert *x509.Certificate
}

var freebsdCertExts = map[string]bool{".pem": true, ".crt": true, ".cer": true}

// scanCertFiles reads the certificate files certctl would read from dirs.
// Like certctl it takes the first certificate in each file. Missing
// directories and files that hold no certificate are skipped.
func scanCertFiles(dirs []string) ([]freebsdCertFile, error) {
	var out []freebsdCertFile
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if !freebsdCertExts[strings.ToLower(filepath.Ext(e.Name()))] {
				continue
			}
			path := filepath.Join(dir, e.Name())
			st, err := os.Stat(path)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			bs, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			certs, err := certutil.Decode(bs)
			if err != nil || len(certs) == 0 || certs[0] == nil {
				if debug {
					fmt.Printf("store/freebsd: skipping %s: no certificate\n", path)
				}
				continue
			}
			out = append(out, freebsdCertFile{path: path, cert: certs[0]})
		}
	}
	return out, nil
}

// untrustedFiles maps a certificate SHA-256 to the untrusted file holding it.
func (s freebsdStore) untrustedFiles() (map[string]string, error) {
	files, err := scanCertFiles(s.layout.untrusted)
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
	files, err := scanCertFiles(s.layout.trusted)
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
		existed := file.Exists(path)
		if err := certutil.ToFile(path, certs[i:i+1]); err != nil {
			return created, err
		}
		if !existed {
			created = append(created, path)
		}
		if err := os.Chmod(path, freebsdPublicFilePerms); err != nil { //nolint:gosec // G302: system CA files are world-readable by design
			return created, err
		}
	}
	return created, nil
}

// writeAndRehash writes certs into dir, runs certctl rehash, and removes
// the files it created when either step fails, so a retry starts clean
// instead of finding files that never made it into the hash links.
func (s freebsdStore) writeAndRehash(dir string, certs []*x509.Certificate) error {
	created, err := writeFreebsdCerts(dir, certs)
	if err == nil {
		err = s.rehash()
	}
	if err == nil {
		return nil
	}
	for _, p := range created {
		_ = os.Remove(p)
	}
	if len(created) > 0 {
		return fmt.Errorf("%w (removed the files this run wrote; if links look stale, run: %s)", err, s.rehashCommand())
	}
	return err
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
	return s.writeAndRehash(s.layout.addDir, add)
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
	return s.writeAndRehash(s.layout.distrustDir, removed)
}

// managedDirs are the directories trustprune writes, as backup
// name and live path. Base system directories are never in this list.
func (s freebsdStore) managedDirs() []struct{ name, dir string } {
	return []struct{ name, dir string }{
		{"trusted", s.layout.addDir},
		{"untrusted", s.layout.distrustDir},
	}
}

// Backup copies the directories trustprune writes into
// ~/.trustprune/freebsd/<unix-second>/{trusted,untrusted}. A directory that
// does not exist yet is recorded as empty so restore can return to it.
func (s freebsdStore) Backup() error {
	if DryRun() {
		var details []string
		for _, m := range s.managedDirs() {
			details = append(details, fmt.Sprintf("mirror %s into %s/%s/<timestamp>/%s", m.dir, backupParentDisplay(), freebsdBackupDir, m.name))
			names, err := listDirBasenames(m.dir)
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
		if file.Exists(m.dir) {
			err = file.MirrorDir(m.dir, dst)
		} else {
			err = os.MkdirAll(dst, freebsdPublicDirPerms) //nolint:gosec // G301: backup of public CA directories
		}
		if err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
	}
	return nil
}

func (s freebsdStore) GetLatestBackup() (string, error) {
	dir, err := getLatestStoreBackup(freebsdBackupDir)
	if err != nil {
		return "", fmt.Errorf("getLatestBackup: error getting freebsd backup directory, err=%w", err)
	}
	return dir, nil
}

func checkFreebsdBackup(dir string) error {
	for _, name := range []string{"trusted", "untrusted"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !st.IsDir() {
			return fmt.Errorf("restore source %s is not a freebsd backup (missing %s/); run trustprune backup first", dir, name)
		}
	}
	return nil
}

type freebsdRestoreDir struct {
	src, live, tmp, aside string
	liveExists, swapped   bool
}

func (d *freebsdRestoreDir) undo() error {
	if !d.swapped {
		return nil
	}
	failed := d.live + ".restore-failed"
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
	return os.RemoveAll(failed)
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
			names, err := listDirBasenames(filepath.Join(dir, m.name))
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
		d := &freebsdRestoreDir{
			src:        filepath.Join(dir, m.name),
			live:       m.dir,
			tmp:        m.dir + ".restore-tmp",
			aside:      m.dir + ".restore-old",
			liveExists: file.Exists(m.dir),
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
		}
		if err := renameDir(d.tmp, d.live); err != nil {
			if d.liveExists {
				_ = renameDir(d.aside, d.live)
			}
			return rollback(err)
		}
		d.swapped = true
	}
	if err := s.rehash(); err != nil {
		return rollback(err)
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
