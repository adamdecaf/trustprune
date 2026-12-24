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

// restoredTree maps a guest path to the host path that holds its content
// after a restore of backup. A restore replaces the share directory, and
// the local directory when the backup records it.
type restoredTree struct {
	backup    string
	local     string // host directory of the local sidecar, or ""
	localGone bool   // the backup records that the local directory was absent
}

func newRestoredTree(backup string) restoredTree {
	t := restoredTree{backup: backup}
	if st, err := os.Lstat(filepath.Join(backup, debianBackupLocalName)); err == nil && st.IsDir() {
		t.local = filepath.Join(backup, debianBackupLocalName)
	} else if _, err := os.Lstat(filepath.Join(backup, debianBackupLocalAbsent)); err == nil {
		t.localGone = true
	}
	return t
}

// hostPath maps guest to its host path in the restored tree. replaced is
// false when the current root decides guest, and absent is true when the
// backup records that the local directory did not exist.
func (t restoredTree) hostPath(guest string) (host string, replaced, absent bool) {
	guest = path.Clean("/" + strings.TrimPrefix(guest, "/"))
	under := func(dir string) (string, bool) {
		if guest == dir {
			return ".", true
		}
		if strings.HasPrefix(guest, dir+"/") {
			return strings.TrimPrefix(guest, dir+"/"), true
		}
		return "", false
	}
	if rel, ok := under("/" + debianCertsDir); ok {
		return filepath.Join(t.backup, filepath.FromSlash(rel)), true, false
	}
	if rel, ok := under("/" + debianLocalDir); ok {
		if t.localGone {
			return "", true, true
		}
		if t.local != "" {
			return filepath.Join(t.local, filepath.FromSlash(rel)), true, false
		}
	}
	return "", false, false
}

// joinGuestLink returns the guest path of a symlink target, resolved
// relative to the link at guest when the target is relative. It returns ""
// for a target that cannot be a guest path.
func joinGuestLink(guest, target string) string {
	if filepath.VolumeName(target) != "" {
		return ""
	}
	t := strings.ReplaceAll(target, "\\", "/")
	if strings.HasPrefix(t, "/") {
		return path.Clean(t)
	}
	return path.Join(path.Dir(guest), t)
}

// restoredIsRegularFile reports whether guest names a regular file in the
// root after restoring backup, following symlinks the way the rebuild does.
func (s offlineLinuxStore) restoredIsRegularFile(t restoredTree, guest string) (bool, error) {
	for hop := 0; hop <= maxRootSymlinkHops; hop++ {
		host, replaced, absent := t.hostPath(guest)
		if absent {
			return false, nil
		}
		if replaced {
			st, err := os.Lstat(host)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return false, nil
				}
				return false, err
			}
			if st.Mode()&os.ModeSymlink == 0 {
				return st.Mode().IsRegular(), nil
			}
			target, err := os.Readlink(host)
			if err != nil {
				return false, err
			}
			guest = joinGuestLink(guest, target)
			if guest == "" {
				return false, nil
			}
			continue
		}
		rel, err := s.root.resolve(guest)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrRootEscape) {
				return false, nil
			}
			return false, err
		}
		st, err := s.root.root.Stat(rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		return st.Mode().IsRegular(), nil
	}
	return false, nil
}

// debianConfSelectsRestored reports whether an entry of conf names a
// regular file in the root after restoring backup.
func (s offlineLinuxStore) debianConfSelectsRestored(backup string, conf []byte) (bool, error) {
	t := newRestoredTree(backup)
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
	t := newRestoredTree(backup)
	found := false
	err := filepath.WalkDir(backup, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != backup && isDebianBackupSidecar(d.Name()) {
			// The local directory sidecar is not under
			// /usr/share/ca-certificates.
			return filepath.SkipDir
		}
		if found || d.IsDir() || isDebianBackupSidecar(d.Name()) || p == backup {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			rel, rerr := filepath.Rel(backup, p)
			if rerr != nil {
				return rerr
			}
			ok, rerr := s.restoredIsRegularFile(t, path.Join("/"+debianCertsDir, filepath.ToSlash(rel)))
			if rerr != nil {
				return rerr
			}
			found = ok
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
