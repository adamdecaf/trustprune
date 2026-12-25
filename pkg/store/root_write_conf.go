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

package store

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// debianConfState describes /etc/ca-certificates.conf as a Debian-style
// rebuild reads it.
type debianConfState struct {
	missing bool // the file does not exist
	enabled bool // the file lists at least one certificate to trust
}

// problem names the configuration state in an error message.
func (c debianConfState) problem() string {
	if c.missing {
		return "is missing"
	}
	return "lists no enabled certificates"
}

// debianConfEntries returns the entries of configuration content that a
// rebuild tries to add. A file that is blank apart from whitespace is
// ignored as a whole, like a missing file, and blank, comment, and
// "!entry" disable lines add nothing.
func debianConfEntries(conf []byte) []string {
	if strings.TrimSpace(string(conf)) == "" {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(conf), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// debianConfStateOf classifies configuration content. Lines that are blank,
// comments, or "!entry" disable lines enable nothing, like a missing file.
// The guards narrow enabled further with the files the entries name.
func debianConfStateOf(conf []byte, missing bool) debianConfState {
	return debianConfState{missing: missing, enabled: len(debianConfEntries(conf)) > 0}
}

// debianConfSelectsInRoot reports whether an entry of conf names a regular
// file in the root, as the rebuild decides which listed entries to add. A
// listed file that is missing, or is not a regular file, is skipped with a
// warning, so a configuration that lists only such files adds nothing.
func (s offlineLinuxStore) debianConfSelectsInRoot(conf []byte) (bool, error) {
	o := s.root
	for _, line := range debianConfEntries(conf) {
		rel, err := o.resolve(path.Join("/"+debianCertsDir, line))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) {
				continue
			}
			return false, err
		}
		st, err := o.root.Stat(rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if st.Mode().IsRegular() {
			return true, nil
		}
	}
	return false, nil
}

// restoredTree maps a guest path to the content it has after a restore of
// backup. A restore replaces the share directory, and the local directory
// when the backup records it.
type restoredTree struct {
	backup string
	share  []string // guest directories the restored share tree is reached by
	local  string   // host directory of the local sidecar, or ""
	locals []string // guest directories the restored local tree is reached by
	gone   []string // guest directories the restore removes
}

func newRestoredTree(s offlineLinuxStore, backup string) restoredTree {
	t := restoredTree{backup: backup, share: []string{debianCertsDir}}
	// A restore replaces the resolved share directory, so a symlink at
	// /usr/share/ca-certificates leads to the restored tree too.
	if s.dir != "" && s.dir != "." && s.dir != debianCertsDir {
		t.share = append(t.share, s.dir)
	}
	if st, err := os.Lstat(filepath.Join(backup, debianBackupLocalName)); err == nil && st.IsDir() {
		t.local = filepath.Join(backup, debianBackupLocalName)
		t.locals = []string{debianLocalDir}
		// The local sidecar is applied after the share entry, so the
		// directory the local entry reaches is resolved in the root with
		// the share tree already restored.
		pre := restoredTree{backup: backup, share: t.share}
		if rel, err := s.restoredResolve(pre, "/"+debianLocalDir); err == nil && rel != "." && rel != debianLocalDir {
			t.locals = append(t.locals, rel)
		}
	} else if _, err := os.Lstat(filepath.Join(backup, debianBackupLocalAbsent)); err == nil {
		// The restore removes the local directory entry as it is,
		// without following a final symlink, at the parent it resolves.
		t.gone = []string{debianLocalDir}
		// The local entry is removed after the share entry is
		// restored, so its parent is resolved in that view.
		pre := restoredTree{backup: backup, share: t.share}
		if parent, err := s.restoredResolve(pre, "/"+path.Dir(debianLocalDir)); err == nil {
			if resolved := path.Join(parent, path.Base(debianLocalDir)); resolved != debianLocalDir {
				t.gone = append(t.gone, resolved)
			}
		}
	}
	return t
}

// under returns the slash-separated path of rel below dir, or of dir
// itself as ".", and whether rel is dir or below it.
func under(rel, dir string) (string, bool) {
	if rel == dir {
		return ".", true
	}
	if strings.HasPrefix(rel, dir+"/") {
		return strings.TrimPrefix(rel, dir+"/"), true
	}
	return "", false
}

// restoredLookup describes the entry at the slash-separated relative path
// rel in the root after the restore, without following a final symlink.
type restoredLookup struct {
	missing bool
	link    bool
	target  string
	dir     bool
	regular bool
}

// restoredNode is restoredLookup for the host entry at p.
func restoredNode(p string) (restoredLookup, error) {
	st, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return restoredLookup{missing: true}, nil
		}
		return restoredLookup{}, err
	}
	n := restoredLookup{dir: st.IsDir(), regular: st.Mode().IsRegular()}
	if st.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(p)
		if err != nil {
			return restoredLookup{}, err
		}
		n.link, n.target = true, target
	}
	return n, nil
}

// restoredEntry looks up the slash-separated relative path rel in the root
// after the restore. Replaced trees are read from the backup, without
// following parent symlinks on the host, and everything else from the
// current root. Sidecar names are reserved only at the top level of a
// replaced tree.
func (s offlineLinuxStore) restoredEntry(t restoredTree, rel string) (restoredLookup, error) {
	for _, dir := range t.gone {
		if _, ok := under(rel, dir); ok {
			return restoredLookup{missing: true}, nil
		}
	}
	type replaced struct {
		dirs []string
		host string
	}
	// The local sidecar is applied after the share entry, so it wins
	// where a live local symlink leads into the share tree.
	for _, r := range []replaced{{t.locals, t.local}, {t.share, t.backup}} {
		if r.host == "" {
			continue
		}
		for _, dir := range r.dirs {
			sub, ok := under(rel, dir)
			if !ok {
				continue
			}
			if sub == "." {
				// The directory entry itself: a symlink there stays in
				// the root and leads to the replaced directory.
				// A dangling symlink is replaced by the restored directory.
				n, err := s.liveEntry(rel)
				if err != nil {
					return n, err
				}
				// Only the restored entry itself can stay a symlink. A
				// resolved alias inside a replaced tree, such as a local
				// alias of share's mozilla, takes the restored contents.
				if n.link && (rel == debianCertsDir || rel == debianLocalDir || rel == s.dir) {
					if _, rerr := s.root.resolve("/" + rel); !errors.Is(rerr, os.ErrNotExist) {
						return n, nil
					}
				}
			}
			if first, _, _ := strings.Cut(sub, "/"); sub != "." && isDebianBackupSidecar(first) {
				return restoredLookup{missing: true}, nil
			}
			return restoredNode(filepath.Join(r.host, filepath.FromSlash(sub)))
		}
	}
	n, err := s.liveEntry(rel)
	if err != nil || !n.missing {
		return n, err
	}
	// Restore creates missing parent directories of a directory it
	// restores.
	dirs := append([]string(nil), t.share...)
	if t.local != "" {
		dirs = append(dirs, t.locals...)
	}
	for _, dir := range dirs {
		if rel != "." && rel != dir && strings.HasPrefix(dir, rel+"/") {
			return restoredLookup{dir: true}, nil
		}
	}
	return n, nil
}

// liveEntry looks up the slash-separated relative path rel in the current
// root without following a final symlink.
func (s offlineLinuxStore) liveEntry(rel string) (restoredLookup, error) {
	st, err := s.root.root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return restoredLookup{missing: true}, nil
		}
		return restoredLookup{}, err
	}
	n := restoredLookup{dir: st.IsDir(), regular: st.Mode().IsRegular()}
	if st.Mode()&os.ModeSymlink != 0 {
		target, err := s.root.root.Readlink(rel)
		if err != nil {
			return restoredLookup{}, err
		}
		n.link, n.target = true, target
	}
	return n, nil
}

// restoredResolve resolves guestPath the way offlineRoot.resolve does, one
// component at a time and expanding each symlink where it is met, but looks
// every component up in the root as it is after the restore.
func (s offlineLinuxStore) restoredResolve(t restoredTree, guestPath string) (string, error) {
	if guestPath == "" {
		return "", errors.New("empty path in root")
	}
	if filepath.VolumeName(guestPath) != "" {
		return "", fmt.Errorf("path %s: %w", guestPath, ErrRootEscape)
	}
	remaining := splitGuestPath(guestPath)
	var stack []string
	hops := 0
	rel := func() string {
		if len(stack) == 0 {
			return "."
		}
		return path.Join(stack...)
	}
	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]
		if seg == ".." {
			if len(stack) == 0 {
				return "", fmt.Errorf("path %s: %w", guestPath, ErrRootEscape)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := path.Join(rel(), seg)
		n, err := s.restoredEntry(t, cand)
		if err != nil {
			return "", err
		}
		if n.missing {
			return "", fmt.Errorf("resolve %s in root: %w", guestPath, os.ErrNotExist)
		}
		if n.link {
			hops++
			if hops > maxRootSymlinkHops {
				return "", fmt.Errorf("resolve %s in root: too many symlink hops", guestPath)
			}
			if filepath.VolumeName(n.target) != "" {
				return "", fmt.Errorf("symlink %s -> %s: %w", cand, n.target, ErrRootEscape)
			}
			tSlash := strings.ReplaceAll(n.target, "\\", "/")
			if strings.HasPrefix(tSlash, "/") {
				stack = nil
			}
			remaining = append(splitGuestPath(tSlash), remaining...)
			continue
		}
		if len(remaining) > 0 && !n.dir {
			return "", fmt.Errorf("resolve %s in root: %s is not a directory: %w", guestPath, cand, os.ErrNotExist)
		}
		stack = append(stack, seg)
	}
	return rel(), nil
}

// restoredIsRegularFile reports whether guest names a regular file in the
// root after restoring backup, following symlinks the way the rebuild does.
func (s offlineLinuxStore) restoredIsRegularFile(t restoredTree, guest string) (bool, error) {
	rel, err := s.restoredResolve(t, guest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) || strings.Contains(err.Error(), "too many symlink hops") {
			return false, nil
		}
		return false, err
	}
	n, err := s.restoredEntry(t, rel)
	if err != nil {
		return false, err
	}
	return !n.missing && n.regular, nil
}

// restoredFileHasCert reports whether guest names a file in the root after
// restoring backup whose content holds certificate bytes, the check
// backupHoldsShareCerts applies to regular files.
func (s offlineLinuxStore) restoredFileHasCert(t restoredTree, guest string) (bool, error) {
	rel, err := s.restoredResolve(t, guest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) || strings.Contains(err.Error(), "too many symlink hops") {
			return false, nil
		}
		return false, err
	}
	var data []byte
	switch host, sub, ok := s.restoredHostPath(t, rel); {
	case ok:
		data, err = os.ReadFile(filepath.Join(host, filepath.FromSlash(sub))) //nolint:gosec // a trustprune backup file
	default:
		data, err = s.root.root.ReadFile(rel)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return len(certFingerprints(data)) > 0 || bytes.Contains(data, []byte("CERTIFICATE-----")), nil
}

// restoredDirHasCert reports whether guest names a directory in the root
// after restoring backup that holds a file with certificate bytes, looking
// through symlinks. seen holds the directories already visited, so symlink
// cycles end the search.
func (s offlineLinuxStore) restoredDirHasCert(t restoredTree, guest string, seen map[string]bool) (bool, error) {
	rel, err := s.restoredResolve(t, guest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) || strings.Contains(err.Error(), "too many symlink hops") {
			return false, nil
		}
		return false, err
	}
	n, err := s.restoredEntry(t, rel)
	if err != nil || n.missing || !n.dir || seen[rel] {
		return false, err
	}
	seen[rel] = true
	var names []string
	if host, sub, ok := s.restoredHostPath(t, rel); ok {
		entries, err := os.ReadDir(filepath.Join(host, filepath.FromSlash(sub)))
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
	} else {
		entries, err := s.root.readDir(rel)
		switch {
		case err == nil:
			for _, e := range entries {
				names = append(names, e.name)
			}
		case errors.Is(err, os.ErrNotExist):
			// A missing parent that restore creates holds the next
			// component of each restored directory below it.
			names = restoredChildNames(t, rel)
		default:
			return false, err
		}
	}
	for _, name := range names {
		// Children are named below the resolved directory, so a symlink
		// cycle revisits the same paths and seen ends the search.
		child := path.Join("/"+rel, name)
		childRel, err := s.restoredResolve(t, child)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) || strings.Contains(err.Error(), "too many symlink hops") {
				continue
			}
			return false, err
		}
		cn, err := s.restoredEntry(t, childRel)
		if err != nil {
			return false, err
		}
		switch {
		case cn.dir:
			ok, err := s.restoredDirHasCert(t, child, seen)
			if err != nil || ok {
				return ok, err
			}
		case cn.regular:
			ok, err := s.restoredFileHasCert(t, child)
			if err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

// restoredChildNames returns the names of the entries below the missing
// relative directory rel that restore creates as parents of a directory it
// restores.
func restoredChildNames(t restoredTree, rel string) []string {
	dirs := append([]string(nil), t.share...)
	if t.local != "" {
		dirs = append(dirs, t.locals...)
	}
	var names []string
	seen := map[string]bool{}
	for _, dir := range dirs {
		sub, ok := under(dir, rel)
		if !ok || sub == "." {
			continue
		}
		next, _, _ := strings.Cut(sub, "/")
		if !seen[next] {
			seen[next] = true
			names = append(names, next)
		}
	}
	return names
}

// restoredHostPath returns the host directory of the backup tree that holds
// the resolved relative path rel after the restore, and the path below it,
// when rel is in a replaced tree. It follows the lookup order of
// restoredEntry.
func (s offlineLinuxStore) restoredHostPath(t restoredTree, rel string) (string, string, bool) {
	for _, dir := range t.gone {
		if _, ok := under(rel, dir); ok {
			return "", "", false
		}
	}
	for _, r := range []struct {
		dirs []string
		host string
	}{{t.locals, t.local}, {t.share, t.backup}} {
		if r.host == "" {
			continue
		}
		for _, dir := range r.dirs {
			if sub, ok := under(rel, dir); ok {
				return r.host, sub, true
			}
		}
	}
	return "", "", false
}

// debianConfSelectsRestored reports whether an entry of conf names a
// regular file in the root after restoring backup.
func (s offlineLinuxStore) debianConfSelectsRestored(backup string, conf []byte) (bool, error) {
	t := newRestoredTree(s, backup)
	for _, line := range debianConfEntries(conf) {
		ok, err := s.restoredIsRegularFile(t, path.Join("/"+debianCertsDir, line))
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// readDebianConf reads /etc/ca-certificates.conf in the root, following a
// symlink inside the root as the rebuild does.
func (s offlineLinuxStore) readDebianConf() ([]byte, bool, error) {
	rel, err := s.root.resolve("/" + debianCertsConf)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	conf, err := s.root.readFile(rel)
	if err != nil {
		return nil, false, err
	}
	return conf, false, nil
}

// certFingerprints returns the SHA-256 fingerprints of the certificates in
// a PEM bundle.
func certFingerprints(data []byte) map[string]bool {
	out := map[string]bool{}
	certs, _ := certutil.ParsePEM(data)
	for _, c := range certs {
		if c != nil {
			out[certutil.GetHexSHA256Fingerprint(*c)] = true
		}
	}
	return out
}

// debianBundleCerts returns the fingerprints of the certificates in the
// bundle of the root. A missing bundle holds none.
func (s offlineLinuxStore) debianBundleCerts() (map[string]bool, error) {
	if s.bundlePath() == "" {
		return nil, nil
	}
	data, err := s.root.readFile(s.bundlePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return certFingerprints(data), nil
}

// debianSourceCerts returns the fingerprints of the certificates in the
// given sources.
func (s offlineLinuxStore) debianSourceCerts(sources []debianSource) (map[string]bool, error) {
	out := map[string]bool{}
	for _, src := range sources {
		data, err := s.root.readFile(src.rel)
		if err != nil {
			return nil, err
		}
		for fp := range certFingerprints(data) {
			out[fp] = true
		}
	}
	return out, nil
}

// debianLocalCerts returns the fingerprints of the certificates in
// /usr/local/share/ca-certificates, which a rebuild adds even when
// /etc/ca-certificates.conf enables nothing.
func (s offlineLinuxStore) debianLocalCerts() (map[string]bool, error) {
	localRel, err := s.root.resolve("/" + debianLocalDir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	local, err := s.root.debianCertFiles(localRel, "/"+debianLocalDir)
	if err != nil {
		return nil, err
	}
	return s.debianSourceCerts(local)
}

// checkDebianConfBeforeWrite refuses add, allowlist, and remove (including
// their --dry-run and --check plans) on a Debian-style offline root whose
// /etc/ca-certificates.conf is missing or enables no certificate while the
// bundle still holds certificates that the configuration does not select.
// A rebuild takes the trusted certificates under /usr/share/ca-certificates
// from that file, so it would drop those certificates from the bundle, and
// allowlist would report 0 kept, 0 removed. Certificates that are in
// /usr/local/share/ca-certificates stay trusted, so a bundle that holds only
// those is not refused. added lists certificates an add would write to the
// local directory.
func (s offlineLinuxStore) checkDebianConfBeforeWrite(added []*x509.Certificate) error {
	if err := s.debianLayout(); err != nil {
		// Other layouts are refused by the operation itself.
		return nil
	}
	conf, missing, err := s.readDebianConf()
	if err != nil {
		return err
	}
	st := debianConfStateOf(conf, missing)
	if st.enabled {
		selects, err := s.debianConfSelectsInRoot(conf)
		if err != nil || selects {
			return err
		}
	}
	bundle, err := s.debianBundleCerts()
	if err != nil {
		return err
	}
	if len(bundle) == 0 {
		return nil
	}
	kept, err := s.debianLocalCerts()
	if err != nil {
		return err
	}
	for _, c := range added {
		if c != nil {
			kept[certutil.GetHexSHA256Fingerprint(*c)] = true
		}
	}
	dropped := 0
	for fp := range bundle {
		if !kept[fp] {
			dropped++
		}
	}
	if dropped == 0 {
		return nil
	}
	return fmt.Errorf("refusing to change the linux store in the root: /%s %s, so rebuilding the bundle would drop %d of the %d certificates in /%s/%s; restore /%s (for example, reinstall the ca-certificates package in the root) before running add, allowlist, or remove",
		debianCertsConf, st.problem(), dropped, len(bundle), debianEtcCertDir, debianBundleName, debianCertsConf)
}

// restoredDebianConf returns the configuration that Restore would leave in
// the root after restoring backup, and whether that configuration is
// missing. A backup without configuration sidecars leaves the current file.
func (s offlineLinuxStore) restoredDebianConf(backup string) ([]byte, bool, error) {
	if data, err := os.ReadFile(filepath.Join(backup, debianBackupConfName)); err == nil { //nolint:gosec // a trustprune backup file
		return data, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if _, err := os.Lstat(filepath.Join(backup, debianBackupConfAbsent)); err == nil {
		return nil, true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	return s.readDebianConf()
}

// backupHoldsShareCerts reports whether a Debian-style offline backup holds
// at least one entry under /usr/share/ca-certificates that is a regular
// file, or a symlink that resolves to a regular file in the root after the
// restore. A dangling symlink holds nothing.
func (s offlineLinuxStore) backupHoldsShareCerts(backup string) (bool, error) {
	t := newRestoredTree(s, backup)
	found := false
	// Directories already searched through share symlinks, shared so a
	// directory without certificates is not searched again.
	seen := map[string]bool{}
	// A backup directory named through a symlink is walked at its
	// target, which is what staging reads.
	walkRoot := backup
	if resolved, err := filepath.EvalSymlinks(backup); err == nil {
		walkRoot = resolved
	}
	err := filepath.WalkDir(walkRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && filepath.Dir(p) == walkRoot && isDebianBackupSidecar(d.Name()) {
			// The local directory sidecar is not under
			// /usr/share/ca-certificates.
			return filepath.SkipDir
		}
		if found || d.IsDir() || p == walkRoot || (filepath.Dir(p) == walkRoot && isDebianBackupSidecar(d.Name())) {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			rel, rerr := filepath.Rel(walkRoot, p)
			if rerr != nil {
				return rerr
			}
			ok, rerr := s.restoredIsRegularFile(t, path.Join("/"+debianCertsDir, filepath.ToSlash(rel)))
			if rerr != nil {
				return rerr
			}
			guest := path.Join("/"+debianCertsDir, filepath.ToSlash(rel))
			if ok {
				// A symlink counts only when the file it reaches holds
				// certificate bytes, like a regular file.
				hasCert, rerr := s.restoredFileHasCert(t, guest)
				if rerr != nil {
					return rerr
				}
				found = hasCert
			} else {
				// A symlink to a directory holds the certificates
				// under that directory.
				hasCert, rerr := s.restoredDirHasCert(t, guest, seen)
				if rerr != nil {
					return rerr
				}
				found = hasCert
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, rerr := os.ReadFile(p) //nolint:gosec // a trustprune backup file
		if rerr != nil {
			return rerr
		}
		if len(certFingerprints(data)) > 0 || bytes.Contains(data, []byte("CERTIFICATE-----")) {
			found = true
		}
		return nil
	})
	return found, err
}

// checkDebianConfBeforeRestore refuses a restore whose rebuilt bundle would
// be missing certificates because the configuration it leaves in the root
// is missing or enables none, while the backup holds certificates under
// /usr/share/ca-certificates. The backup does not record which of those
// certificates the bundle held, so restore cannot rebuild it, and reporting
// success would leave the bundle without them.
func (s offlineLinuxStore) checkDebianConfBeforeRestore(backup string) error {
	if err := s.debianLayout(); err != nil {
		return nil
	}
	conf, missing, err := s.restoredDebianConf(backup)
	if err != nil {
		return err
	}
	st := debianConfStateOf(conf, missing)
	if st.enabled {
		selects, err := s.debianConfSelectsRestored(backup, conf)
		if err != nil || selects {
			return err
		}
	}
	hasCerts, err := s.backupHoldsShareCerts(backup)
	if err != nil {
		return err
	}
	if !hasCerts {
		return nil
	}
	return fmt.Errorf("refusing to restore the linux store in the root: /%s %s after the restore, so rebuilding the bundle would drop the certificates the backup holds under /%s; nothing was changed. Restore /%s in the root first, or restore from a backup taken while /%s listed the enabled certificates",
		debianCertsConf, st.problem(), debianCertsDir, debianCertsConf, debianCertsConf)
}
