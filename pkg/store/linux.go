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

//go:build linux
// +build linux

package store

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

type cadir struct {
	// directory for new/custom certificates
	add string

	// base dir for all ca certs
	dir string

	// the filepath containing all certs (optional)
	all string

	// reload/refresh command
	refresh string

	// p11-kit distrust dir. When set, Remove writes PEM overlays here
	// instead of rewriting files in dir: update-ca-trust regenerates the
	// bundle from trust-source, so editing extracted PEMs does not stick.
	blocklist string
}

func (ca *cadir) empty() bool {
	if ca == nil {
		return false
	}
	path, err := filepath.Abs(ca.all)
	return err != nil || !file.Exists(path)
}

var (
	// First matching `all` bundle wins. Fedora/RHEL/Rocky and Arch are
	// listed before Debian because they also ship
	// /etc/ssl/certs/ca-certificates.crt as a compatibility symlink.
	cadirs = []cadir{
		// Fedora/RHEL/CentOS/Rocky
		{
			add:       "/etc/pki/ca-trust/source/anchors",
			dir:       "/etc/pki/ca-trust/source",
			all:       "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			refresh:   "/usr/bin/update-ca-trust",
			blocklist: "/etc/pki/ca-trust/source/blocklist",
		},
		// Arch (p11-kit)
		{
			add:       "/etc/ca-certificates/trust-source/anchors",
			dir:       "/etc/ca-certificates/trust-source",
			all:       "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
			refresh:   "/usr/bin/update-ca-trust",
			blocklist: "/etc/ca-certificates/trust-source/blocklist",
		},
		// Debian/Ubuntu/Alpine/Gentoo (wiki.gentoo.org/wiki/Certificates:
		// app-misc/ca-certificates + update-ca-certificates; local anchors
		// live under /usr/local/share/ca-certificates, which may be absent).
		{
			add:     "/usr/local/share/ca-certificates",
			dir:     "/usr/share/ca-certificates",
			all:     "/etc/ssl/certs/ca-certificates.crt",
			refresh: "/usr/sbin/update-ca-certificates",
		},
	}

	linuxBackupDir = "linux"

	// Public p11-kit trust-source modes. Distro blocklist dirs are 0755
	// and the PEM overlays must be world-readable for p11-kit clients.
	linuxPublicDirPerms  os.FileMode = 0o755
	linuxPublicFilePerms os.FileMode = 0o644
)

type linuxStore struct {
	ca cadir
}

var (
	_ Store    = linuxStore{}
	_ Lister   = linuxStore{}
	_ Modifier = linuxStore{}
	_ Saver    = linuxStore{}
	_ Informer = linuxStore{}
)

func selectCadir(dirs []cadir) (cadir, bool) {
	for _, ca := range dirs {
		if !ca.empty() {
			return ca, true
		}
	}
	return cadir{}, false
}

func platform() Store {
	ca, _ := selectCadir(cadirs)
	return linuxStore{ca: ca}
}

func (s linuxStore) Add(certs []*x509.Certificate) error {
	if s.ca.empty() {
		return errors.New("unable to find certificate directory")
	}

	if DryRun() {
		details := []string{fmt.Sprintf("add directory %s", s.ca.add)}
		details = append(details, reportDryRunCerts("add", certs)...)
		if len(certs) > 0 {
			details = append(details, fmt.Sprintf("then run %s", s.ca.refresh))
		}
		reportDryRun("add certificates to", "linux", s.ca.dir, details...)
		return nil
	}

	// Every add that writes serializes with other adds and restores on an
	// advisory lock, interactive or not, so an overlapping run cannot undo or
	// replace another's files (issue #631).
	if len(certs) > 0 {
		unlock, err := s.lockStore()
		if err != nil {
			return err
		}
		defer unlock()
	}

	// Gentoo (and a fresh Debian-style layout) may lack the local add
	// directory until an admin creates it; create it before writing.
	if len(certs) > 0 {
		if err := os.MkdirAll(s.ca.add, linuxPublicDirPerms); err != nil { //nolint:gosec // G301: system CA add dir is world-traversable by design
			return fmt.Errorf("create certificate add directory %s: %w", s.ca.add, err)
		}
	}

	// install each certificate
	undo := &addedFiles{}
	for i := range certs {
		fp := certutil.GetHexSHA256Fingerprint(*certs[i])
		path := filepath.Join(s.ca.add, fmt.Sprintf("%s.crt", fp))

		if file.Unattended() {
			if err := undo.record(path); err != nil {
				return undo.fail(err)
			}
		}
		body, err := certutil.EncodePEMEntries([]certutil.PEMEntry{{Cert: certs[i]}})
		if err != nil {
			if file.Unattended() {
				return undo.fail(err)
			}
			return err
		}
		if file.Unattended() {
			// Remember the bytes this run writes, rather than re-reading the
			// file, so a created file stays eligible for rollback even if it
			// cannot be read back.
			undo.recordWritten(path, body)
		}
		if err := writeCertAtomic(path, body); err != nil {
			if file.Unattended() {
				return undo.fail(err)
			}
			return err
		}
	}

	if len(certs) > 0 {
		if err := s.rebundleCerts(); err != nil {
			// An unattended add that fails must not leave a certificate that a
			// later refresh would trust (issue #631).
			return undo.fail(err)
		}
	}
	return nil
}

// fail rolls back this run's writes and returns err, adding the paths that
// could not be undone.
func (a *addedFiles) fail(err error) error {
	if left := a.rollback(); len(left) > 0 {
		return fmt.Errorf("%v; could not undo the added certificate files, left in place: %s", err, strings.Join(left, ", ")) //nolint:errorlint // %v on purpose: a wrapped *exec.ExitError satisfies cli.ExitCoder
	}
	return err
}

// addedFiles remembers the state of certificate files before an unattended
// add, so a failed refresh can remove files this call created and restore
// files it overwrote.
type addedFiles struct {
	prior []addedFile
}

type addedFile struct {
	path    string
	existed bool
	data    []byte
	mode    os.FileMode
	// written is the content this run wrote, and wroteIt is set once the
	// write was attempted. Rollback only touches a file that still holds it.
	written []byte
	wroteIt bool
}

func (a *addedFiles) record(path string) error {
	for _, p := range a.prior {
		if p.path == path {
			return nil
		}
	}
	f := addedFile{path: path}
	st, err := os.Lstat(path) //nolint:gosec // G703: path is the store add directory plus a fingerprint
	switch {
	case os.IsNotExist(err):
		// Confirmed absent: rollback may remove a file this call creates.
	case err != nil:
		return fmt.Errorf("inspect %s before adding: %w", path, err)
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s exists and is not a regular file; not adding over it", path)
	default:
		data, err := os.ReadFile(path) //nolint:gosec // G304: path is the store's own add directory plus a fingerprint
		if err != nil {
			return fmt.Errorf("read existing %s before adding: %w", path, err)
		}
		f.existed, f.data, f.mode = true, data, st.Mode().Perm()
	}
	a.prior = append(a.prior, f)
	return nil
}

// recordWritten remembers the bytes this run writes to path.
func (a *addedFiles) recordWritten(path string, body []byte) {
	for i := range a.prior {
		if a.prior[i].path == path {
			a.prior[i].written, a.prior[i].wroteIt = body, true
			return
		}
	}
}

const (
	addSame = iota
	addReplaced
	addUnreadable
)

// state reports whether path still holds what this run wrote. Under the add
// lock no other trustprune run can replace it, but a file changed by
// something else is left alone. A created file that cannot be read is still
// undone, but an overwritten one that cannot be read back cannot be compared,
// so it is reported as left in place.
func (f addedFile) state() int {
	if !f.wroteIt {
		return addReplaced
	}
	data, err := os.ReadFile(f.path) //nolint:gosec // G304: path is the store's own add directory plus a fingerprint
	switch {
	case os.IsNotExist(err):
		return addReplaced
	case err != nil:
		if !f.existed {
			// Unreadable: still undo it when this run created it, since the
			// lock rules out another trustprune run having replaced it.
			return addSame
		}
		return addUnreadable
	case bytes.Equal(data, f.written):
		return addSame
	}
	return addReplaced
}

// rollback undoes this run's writes and returns the paths it could not undo.
func (a *addedFiles) rollback() []string {
	var left []string
	for _, f := range a.prior {
		switch f.state() {
		case addReplaced:
			continue
		case addUnreadable:
			left = append(left, f.path)
			continue
		}
		if f.existed {
			if err := writeFileAtomic(f.path, f.data, f.mode); err != nil {
				left = append(left, f.path)
			}
			continue
		}
		if err := os.Remove(f.path); err != nil && !os.IsNotExist(err) {
			left = append(left, f.path)
		}
	}
	return left
}

// addTempPrefix starts the names of temporary files used while adding. The
// leading dot and the lack of a certificate extension keep a leftover out of
// update-ca-certificates and update-ca-trust.
const addTempPrefix = ".trustprune-add-"

// writeCertAtomic writes body to path through a temporary file in the same
// directory, so a failed write never leaves a partial file at path.
func writeCertAtomic(path string, body []byte) error {
	perms := os.FileMode(file.TempFilePermissions)
	if st, err := os.Stat(path); err == nil { //nolint:gosec // G703: path is the store add directory plus a fingerprint
		perms = st.Mode().Perm()
	}
	return writeFileAtomic(path, body, perms)
}

// writeFileAtomic writes body to a temporary file next to path, syncs it,
// sets mode, and renames it over path. The temporary file is removed if any
// step fails.
func writeFileAtomic(path string, body []byte, mode os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), addTempPrefix+"*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(name) //nolint:gosec // G703: temp file created in the store add directory
		}
	}()
	if _, err = tmp.Write(body); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil { //nolint:gosec // G302: certificate files keep the mode ToFile gave them
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path) //nolint:gosec // G703: both paths are in the store add directory
}

// addLockWait bounds how long an add waits for another one.
var addLockWait = 30 * time.Second

// lockStore takes the lock that serializes adds and restores. It locks the
// parent of the CA directory, not the add directory: on Fedora/RHEL and Arch
// the add directory is inside the CA directory, which restore swaps for a new
// directory, so a lock on either would not follow the swap.
func (s linuxStore) lockStore() (func(), error) {
	return lockStoreDir(filepath.Dir(filepath.Clean(s.ca.dir)))
}

// lockStoreDir takes an exclusive advisory lock on dir itself and returns the
// function that releases it. Locking a directory needs no lock file, so
// nothing new appears in the store for list, backup or refresh to pick up. It
// waits up to addLockWait, then fails with a one-line error. The lock is
// released when the process exits.
func lockStoreDir(dir string) (func(), error) {
	f, err := os.Open(dir) //nolint:gosec // G304: the parent of the store's CA directory
	if err != nil {
		return nil, fmt.Errorf("cannot lock %s for an add or restore: %v", dir, err) //nolint:errorlint // %v on purpose: keep the error text one line and not an *os.PathError chain
	}
	deadline := time.Now().Add(addLockWait)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("cannot lock %s for an add or restore: %v", dir, err) //nolint:errorlint // %v on purpose: keep the error text one line and not an *os.PathError chain
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Backup takes a snapshot of the current CA directory into
// ~/.trustprune/linux/<unix-second> (or the platform backup parent). Each
// call gets its own directory: the timestamp is created exclusively, and
// the second is bumped if that name already exists, so two backups in the
// same second never merge. A failed copy removes the new directory so a
// partial snapshot cannot become latest.
func (s linuxStore) Backup() error {
	if DryRun() {
		names, err := listDirBasenames(s.ca.dir)
		if err != nil {
			return err
		}
		details := []string{fmt.Sprintf("mirror %s into %s/%s/<timestamp>", s.ca.dir, backupParentDisplay(), linuxBackupDir)}
		for _, name := range names {
			details = append(details, fmt.Sprintf("include %s", name))
		}
		reportDryRun("backup", "linux", s.ca.dir, details...)
		return nil
	}
	parent, err := getBackupDir(linuxBackupDir)
	if err != nil {
		return err
	}
	dir, err := mkdirExclusiveTimestamp(parent)
	if err != nil {
		return err
	}
	if err := file.MirrorDir(s.ca.dir, dir); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	return nil
}

// backupTrustEntries describes what Backup copies: every file under ca.dir,
// including local anchors and, on p11-kit layouts, the blocklist. List reads
// the generated bundle instead, which misses a blocklist change until the
// bundle is regenerated and anything else in ca.dir that is not in it.
func (s linuxStore) backupTrustEntries() ([]backupTrustEntry, error) {
	if s.ca.empty() {
		return nil, nil
	}
	return treeTrustEntries(s.ca.dir, "", false, false, func(path string) string {
		if underDir(path, s.ca.blocklist) {
			return "distrusted"
		}
		return "trusted"
	})
}

// underDir reports whether p is dir or inside it, lexically.
func underDir(p, dir string) bool {
	if dir == "" {
		return false
	}
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

// backupContentEntries hashes a backup Backup made, which mirrors ca.dir, with
// the same rules as backupTrustEntries.
func (s linuxStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	blocklist := ""
	if s.ca.blocklist != "" {
		rel, err := filepath.Rel(s.ca.dir, s.ca.blocklist)
		if err != nil {
			return nil, err
		}
		blocklist = filepath.Join(backup, rel)
	}
	return treeTrustEntries(backup, "", false, false, func(path string) string {
		if underDir(path, blocklist) {
			return "distrusted"
		}
		return "trusted"
	})
}

func (s linuxStore) GetLatestBackup() (string, error) {
	dir, err := getLatestStoreBackup(linuxBackupDir)
	if err != nil {
		return "", fmt.Errorf("getLatestBackup: error getting linux backup directory, err=%w", err)
	}
	return dir, nil
}

func (s linuxStore) uname(args ...string) string {
	out, err := exec.Command("uname", args...).CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (s linuxStore) GetInfo() *Info {
	path := s.ca.all
	if path == "" {
		path = s.ca.dir
	}
	return &Info{
		Name:    s.uname("-o"), // GNU/Linux,
		Version: s.uname("-r"), // 4.9.60-linuxkit-aufs
		Path:    path,
	}
}

// List returns the x509 Certificates trusted on a Linux system
//
// Note: Linux does not offer support for "untrusting" a certificate
// it must be removed instead.
func (s linuxStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	if s.ca.empty() {
		return nil, nil
	}

	bytes, err := os.ReadFile(s.ca.all)
	if err != nil {
		return nil, err
	}

	certs, err := certutil.ParsePEM(bytes)
	if err != nil {
		return nil, err
	}

	return certs, nil
}

// Remove deactivates CA certificates that are not on the allowlist, then
// refreshes the system bundle. Debian-style cadirs rewrite files under dir.
// p11-kit cadirs (Fedora/RHEL/Rocky, Arch) write distrust PEMs into blocklist.
func (s linuxStore) Remove(al allowlist.Allowlist) error {
	if s.ca.blocklist != "" {
		return s.removeWithBlocklist(al)
	}

	type item struct {
		path string
		kept certutil.PEMResult
	}
	var items []item
	var keptCerts []*x509.Certificate
	var removedCerts []*x509.Certificate
	var rawKeep []string
	var details []dryRunDetail
	// Read every file before writing so a parse error leaves the directory unchanged.
	if s.ca.dir == "" {
		return fmt.Errorf("store/linux: no CA certificate directory was found")
	}
	err := filepath.Walk(s.ca.dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			// A missing or unreadable CA directory is an error, not an
			// empty plan.
			return err
		}
		if info.IsDir() {
			return nil
		}
		if outside, target := s.symlinkOutsideStore(path); outside {
			// Writing rewrites the file in place, which follows a symlink
			// and would change its target. Backup copies only the link, so
			// a target outside the CA directory could not be restored.
			// Leave the link and its target alone.
			// stderr, so a JSON or --count result on stdout stays parseable.
			fmt.Fprintf(os.Stderr, "store/linux: leaving symlink %s -> %s unchanged: its target is outside %s and no backup holds it\n", path, target, s.ca.dir)
			return nil
		}
		parsed, err := certutil.FromFileResult(path)
		if err != nil {
			return err
		}
		kept, removed := parsed.KeepMatching(al.Matches)
		items = append(items, item{path: path, kept: kept})
		keptCerts = append(keptCerts, kept.Certs...)
		removedCerts = append(removedCerts, removed...)
		for i := range removed {
			details = append(details, dryRunCertLine(fmt.Sprintf("remove %s from %s", formatCertLine(removed[i]), path), removed[i]))
		}
		rawKeep = append(rawKeep, unparsablePEMLines(path, kept.Entries)...)
		details = appendDryRunTexts(details, reportKeptRawPEMIn(path, kept.Entries)...)
		return nil
	})
	if err != nil {
		return err
	}
	if finishAllowlist(al, "linux", s.ca.dir, keptCerts, removedCerts, rawKeep, []string{fmt.Sprintf("then run %s", s.ca.refresh)}, details) {
		return nil
	}
	for _, it := range items {
		if err := writeCAFile(it.path, it.kept.Entries); err != nil {
			return err
		}
	}
	return s.rebundleCerts()
}

// writeCAFile rewrites a CA file. A file with other hard links (which may be
// outside the CA directory, where no backup holds them) is replaced with a
// new file by rename instead of being rewritten in place, so the other links
// keep their contents and restoring the backup fully undoes the change.
func writeCAFile(path string, entries []certutil.PEMEntry) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return certutil.ToFileEntries(path, entries)
	}
	st, err := os.Stat(real)
	if err != nil {
		return certutil.ToFileEntries(path, entries)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Nlink <= 1 {
		return certutil.ToFileEntries(path, entries)
	}
	body, err := certutil.EncodePEMEntries(entries)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(real), ".trustprune-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	_, err = tmp.Write(body)
	if err == nil {
		err = tmp.Chmod(st.Mode().Perm())
	}
	if err == nil {
		// Keep the owner when we can; an unprivileged run keeps its own.
		_ = tmp.Chown(int(sys.Uid), int(sys.Gid))
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmpName, real)
}

// symlinkOutsideStore reports whether path is a symlink (to a file or
// through directories) whose target is not inside the CA directory. A
// dangling link counts as outside. target is the resolved target, or the
// link text when it cannot be resolved.
func (s linuxStore) symlinkOutsideStore(path string) (outside bool, target string) {
	lst, err := os.Lstat(path)
	if err != nil {
		return false, ""
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		if lst.Mode()&os.ModeSymlink != 0 {
			link, _ := os.Readlink(path)
			return true, link
		}
		return false, ""
	}
	if lst.Mode()&os.ModeSymlink == 0 && samePath(real, path) {
		return false, ""
	}
	dir := resolveExisting(mustAbs(s.ca.dir))
	if keyWithin(pathKey(real), pathKey(dir)) {
		return false, ""
	}
	return true, real
}

func mustAbs(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func (s linuxStore) removeWithBlocklist(al allowlist.Allowlist) error {
	certs, err := s.List(nil)
	if err != nil {
		return err
	}

	var keptCerts []*x509.Certificate
	var removed []*x509.Certificate
	for i := range certs {
		if al.Matches(certs[i]) {
			keptCerts = append(keptCerts, certs[i])
			continue
		}
		removed = append(removed, certs[i])
	}

	extras := []string{
		fmt.Sprintf("blocklist directory %s", s.ca.blocklist),
		fmt.Sprintf("then run %s", s.ca.refresh),
	}
	if finishAllowlist(al, "linux", s.ca.dir, keptCerts, removed, nil, extras, reportDryRunCertDetails("remove", removed)) {
		return nil
	}

	snapshot := s.ca.blocklist + ".allowlist-old"
	if _, err := os.Lstat(snapshot); err == nil {
		return fmt.Errorf("previous allowlist left %s; inspect it and remove it, then rerun", snapshot)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", snapshot, err)
	}
	existed := file.Exists(s.ca.blocklist)
	if existed {
		if err := file.MirrorDir(s.ca.blocklist, snapshot); err != nil {
			_ = os.RemoveAll(snapshot)
			return err
		}
	}

	rollback := func() error {
		if existed {
			if err := os.RemoveAll(s.ca.blocklist); err != nil {
				return err
			}
			if err := file.MirrorDir(snapshot, s.ca.blocklist); err != nil {
				return err
			}
		} else if err := os.RemoveAll(s.ca.blocklist); err != nil {
			return err
		}
		return os.RemoveAll(snapshot)
	}

	fail := func(err error) error {
		if rerr := rollback(); rerr != nil {
			fmt.Printf("store/linux: previous blocklist moved aside to %s\n", snapshot)
			return fmt.Errorf("%w (previous blocklist still at %s)", err, snapshot)
		}
		return err
	}

	if err := os.MkdirAll(s.ca.blocklist, linuxPublicDirPerms); err != nil { //nolint:gosec // G301: p11-kit trust-source blocklist is a public system CA directory
		return fail(err)
	}
	if err := os.Chmod(s.ca.blocklist, linuxPublicDirPerms); err != nil {
		return fail(err)
	}
	for i := range removed {
		fp := certutil.GetHexSHA256Fingerprint(*removed[i])
		path := filepath.Join(s.ca.blocklist, fmt.Sprintf("%s.crt", fp))
		if err := certutil.ToFile(path, removed[i:i+1]); err != nil {
			return fail(err)
		}
		if err := os.Chmod(path, linuxPublicFilePerms); err != nil {
			return fail(err)
		}
	}

	if err := s.rebundleCerts(); err != nil {
		return fail(err)
	}
	if err := os.RemoveAll(snapshot); err != nil {
		fmt.Printf("store/linux: warning: could not fully remove %s after allowlist: %v (remaining contents may be incomplete)\n", snapshot, err)
	}
	return nil
}

// linuxBackupHasFiles refuses a restore source that is not a directory or
// that contains no files (source sidecars do not count). An empty tree must
// not replace the live CA directory.
func linuxBackupHasFiles(dir, dst string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("linux backup %s: %w", dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("linux restore source %s is not a directory; the live store is a CA directory", dir)
	}
	found := false
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if isBackupSourceSidecar(info.Name()) {
			return nil
		}
		found = true
		return filepath.SkipAll
	})
	if err != nil {
		return fmt.Errorf("linux backup %s: %w", dir, err)
	}
	if !found {
		return fmt.Errorf("restore source %s contains no certificate files; refusing to overwrite %s", dir, dst)
	}
	return nil
}

// linuxMirrorDir copies a backup tree; tests swap it to simulate copy failures.
var linuxMirrorDir = file.MirrorDir

func (s linuxStore) Restore(where string) error {
	dir := where
	var err error
	if dir == "" {
		dir, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if dir == "" {
			return errNoBackup("linux", linuxBackupDir)
		}
	}
	if err := linuxBackupHasFiles(dir, s.ca.dir); err != nil {
		return err
	}
	if debug {
		fmt.Printf("store/linux: restoring from backup dir %s\n", dir)
	}

	if DryRun() {
		names, err := listDirBasenames(dir)
		if err != nil {
			return err
		}
		details := restoreFileDetails(dir, s.ca.dir, names)
		details = append(details, fmt.Sprintf("then run %s", s.ca.refresh))
		reportDryRun("restore", "linux", s.ca.dir, details...)
		return nil
	}

	// Take the same lock adds take, to serialize restore with add (issue
	// #631). The lock is on the parent of the CA directory, which the swap
	// below does not replace.
	unlock, err := s.lockStore()
	if err != nil {
		return err
	}
	defer unlock()

	// Mirror into a sibling temp dir, then swap into place. A failed copy
	// must leave the live CA directory untouched.
	tmp := s.ca.dir + ".restore-tmp"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	err = linuxMirrorDir(dir, tmp)
	if err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	if err := dropBackupManifest(tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}

	aside := s.ca.dir + ".restore-old"
	liveExists := file.Exists(s.ca.dir)
	if liveExists {
		if err := os.RemoveAll(aside); err != nil {
			_ = os.RemoveAll(tmp)
			return err
		}
		if err := renameAside(s.ca.dir, aside); err != nil {
			_ = os.RemoveAll(tmp)
			return err
		}
	}

	if err := renameDir(tmp, s.ca.dir); err != nil {
		_ = os.RemoveAll(tmp)
		if liveExists {
			if rerr := renameDir(aside, s.ca.dir); rerr != nil {
				fmt.Printf("store/linux: previous CA directory moved aside to %s\n", aside)
				return fmt.Errorf("%w (previous CA dir still at %s)", err, aside)
			}
		}
		return err
	}

	// Keep aside until update-ca-certificates (rebundleCerts) succeeds so
	// a refresh failure can roll the live directory back.
	if err := s.rebundleCerts(); err != nil {
		if liveExists {
			failed := s.ca.dir + ".restore-failed"
			_ = os.RemoveAll(failed)
			if rerr := renameDir(s.ca.dir, failed); rerr != nil {
				// Aside still holds the previous CA dir; tell the operator where.
				fmt.Printf("store/linux: previous CA directory moved aside to %s\n", aside)
				return fmt.Errorf("%w (previous CA dir still at %s)", err, aside)
			}
			if rerr := renameDir(aside, s.ca.dir); rerr != nil {
				_ = renameDir(failed, s.ca.dir)
				fmt.Printf("store/linux: previous CA directory moved aside to %s\n", aside)
				return fmt.Errorf("failed to restore previous CA dir from %s: %w", aside, errors.Join(err, rerr))
			}
			_ = os.RemoveAll(failed)
		}
		return err
	}

	if liveExists {
		if err := os.RemoveAll(aside); err != nil {
			// Restore already applied; warn about leftover path (contents may be partial).
			fmt.Printf("store/linux: warning: could not fully remove %s after restore: %v (remaining contents may be incomplete)\n", aside, err)
		}
	}
	return nil
}

// Update the certs trust system-wide. Escalates via sudo when available,
// otherwise su, and only when not already root (issue #134).
func (s linuxStore) rebundleCerts() error {
	var out bytes.Buffer

	file.SetPrivilegePath(s.ca.dir)
	cmd, err := file.ElevatedCommand(s.ca.refresh)
	if err != nil {
		return fmt.Errorf("error updating trust status: %w", err)
	}
	cmd.Stdout = &out
	var errOut bytes.Buffer
	if file.NonInteractive() {
		cmd.Stdin = nil
		cmd.Stderr = &errOut
	}

	if debug {
		fmt.Println("store/linux: updated CA certificates")
	}

	err = cmd.Run()
	if err != nil {
		if file.Unattended() {
			// sudo is used only when the process is not root and escalation
			// is allowed. Otherwise the refresh ran directly.
			ranSudo := os.Getuid() != 0 && !file.NoEscalate()
			detail := out.String() + "\n" + errOut.String()
			return fmt.Errorf("error updating trust status: %w", file.PrivilegeFailure(file.PrivilegeTarget(s.ca.dir), ranSudo, err, detail))
		}
		return fmt.Errorf("error updating trust status: err=%w, out=%s", err, out.String())
	}
	return nil
}
