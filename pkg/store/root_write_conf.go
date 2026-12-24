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
	"os"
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

// debianConfStateOf classifies configuration content. Lines that are blank,
// comments, or "!entry" disable lines enable nothing, like a missing file.
func debianConfStateOf(conf []byte, missing bool) debianConfState {
	st := debianConfState{missing: missing}
	for _, line := range strings.Split(string(conf), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		st.enabled = true
		break
	}
	return st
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

// debianShareHasCerts reports whether /usr/share/ca-certificates in the root
// holds at least one certificate.
func (s offlineLinuxStore) debianShareHasCerts() (bool, error) {
	if s.dir == "" {
		return false, nil
	}
	files, err := s.root.debianCAFiles(s.dir)
	if err != nil {
		return false, err
	}
	for _, f := range files {
		target := f.rel
		if f.isLink {
			resolved, err := s.root.resolve("/" + f.rel)
			if err != nil {
				if errors.Is(err, ErrRootEscape) || errors.Is(err, os.ErrNotExist) {
					continue
				}
				return false, err
			}
			target = resolved
		}
		data, err := s.root.readFile(target)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, err
		}
		if len(certFingerprints(data)) > 0 {
			return true, nil
		}
	}
	return false, nil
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
		return nil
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
// at least one certificate under /usr/share/ca-certificates.
func backupHoldsShareCerts(backup string) (bool, error) {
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
		if found || d.IsDir() || !d.Type().IsRegular() || isDebianBackupSidecar(d.Name()) {
			return nil
		}
		if p == backup {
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
		return nil
	}
	hasCerts, err := backupHoldsShareCerts(backup)
	if err != nil {
		return err
	}
	if !hasCerts {
		hasCerts, err = s.debianShareHasCerts()
		if err != nil {
			return err
		}
	}
	if !hasCerts {
		return nil
	}
	return fmt.Errorf("refusing to restore the linux store in the root: /%s %s after the restore, so rebuilding the bundle would drop the certificates the backup holds under /%s; nothing was changed. Restore /%s in the root first, or restore from a backup taken while /%s listed the enabled certificates",
		debianCertsConf, st.problem(), debianCertsDir, debianCertsConf, debianCertsConf)
}
