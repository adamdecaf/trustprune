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
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// offlineJavaStore is a Java cacerts keystore (JKS or PKCS#12) inside an
// offline root filesystem. It reads and writes the keystore in process, so it
// never runs keytool or sudo and never looks at the host JAVA_HOME or host
// Java installations.
type offlineJavaStore struct {
	root    *offlineRoot
	path    string // resolved keystore path relative to root
	backups string
}

var (
	_ Store               = offlineJavaStore{}
	_ Lister              = offlineJavaStore{}
	_ Modifier            = offlineJavaStore{}
	_ Saver               = offlineJavaStore{}
	_ Informer            = offlineJavaStore{}
	_ backupContentLister = offlineJavaStore{}
)

func (offlineJavaStore) offlineStore() {}

const (
	offlineJavaDebianCacerts = "/etc/ssl/certs/java/cacerts"
	offlineJavaJVMDir        = "usr/lib/jvm"
	javaBackupFilename       = "cacerts"
)

// ForAppInRootStore is ForAppInRoot with a keystore override. override is the
// --store value: a path inside the root, given either as a guest path (such
// as /opt/jdk/lib/security/cacerts) or as a host path under the root
// directory. It is resolved and confined within the root. override is only
// accepted for --app java.
func ForAppInRootStore(app, root, override string) (Store, error) {
	if strings.TrimSpace(override) == "" {
		return ForAppInRoot(app, root)
	}
	if !strings.EqualFold(strings.TrimSpace(app), "java") {
		return nil, fmt.Errorf("--root with --store is only supported for --app java")
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		return nil, err
	}
	s, err := javaInOpenRoot(o, override)
	if err != nil {
		_ = o.Close()
		return nil, err
	}
	return s, nil
}

func javaInOpenRoot(o *offlineRoot, override string) (Store, error) {
	var resolved string
	if strings.TrimSpace(override) != "" {
		guest := override
		if filepath.IsAbs(override) {
			if rel, err := filepath.Rel(o.path, override); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				guest = "/" + filepath.ToSlash(rel)
			}
		}
		r, err := o.resolve(guest)
		if err != nil {
			return nil, fmt.Errorf("store/java: keystore %s in root %s: %w", override, o.path, err)
		}
		resolved = r
	} else {
		candidates := []string{offlineJavaDebianCacerts}
		if dir, err := o.resolve("/" + offlineJavaJVMDir); err == nil {
			if entries, err := o.readDir(dir); err == nil {
				names := make([]string, 0, len(entries))
				for _, e := range entries {
					names = append(names, e.name)
				}
				sort.Strings(names)
				for _, n := range names {
					candidates = append(candidates,
						"/"+offlineJavaJVMDir+"/"+n+"/lib/security/cacerts",
						"/"+offlineJavaJVMDir+"/"+n+"/jre/lib/security/cacerts")
				}
			}
		}
		for _, gp := range candidates {
			r, _, err := firstExistingInRoot(o, []string{gp})
			if err != nil {
				return nil, err
			}
			if r == "" {
				continue
			}
			if st, err := o.root.Stat(r); err == nil && st.Mode().IsRegular() {
				resolved = r
				break
			}
		}
		if resolved == "" {
			return nil, storeNotFound("java", "cacerts keystore", o.path, "looked for /etc/ssl/certs/java/cacerts and /usr/lib/jvm/*/lib/security/cacerts in the root; pass --store <path in root> to select one")
		}
	}
	st, err := o.root.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("store/java: keystore %s: %w", o.abs(resolved), err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("store/java: keystore path %s is not a regular file", o.abs(resolved))
	}
	return offlineJavaStore{root: o, path: resolved, backups: offlineBackupNamespace(o.path, javaBackupDir)}, nil
}

func (s offlineJavaStore) closeRoot() error { return s.root.Close() }

func (s offlineJavaStore) GetInfo() *Info {
	return &Info{Name: "java-root", Path: s.root.abs(s.path)}
}

func (s offlineJavaStore) load() (*parsedKeystore, error) {
	data, err := s.root.readFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.root.abs(s.path), err)
	}
	k, err := parseKeystore(data, keystorePassword())
	if err != nil {
		return nil, fmt.Errorf("store/java: keystore %s: %w", s.root.abs(s.path), err)
	}
	return k, nil
}

func (s offlineJavaStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	k, err := s.load()
	if err != nil {
		return nil, err
	}
	return k.certificates(), nil
}

func (s offlineJavaStore) save(k *parsedKeystore) error {
	data, err := k.encode(keystorePassword())
	if err != nil {
		return err
	}
	return s.root.writeFileAtomic(s.path, data, 0o644)
}

func (s offlineJavaStore) Add(certs []*x509.Certificate) error {
	k, err := s.load()
	if err != nil {
		return err
	}
	add, present := partitionNewCerts(k.certificates(), certs)
	if DryRun() {
		reportDryRunAdd("java", s.root.abs(s.path), add, present)
		return nil
	}
	reportAlreadyPresent(present)
	if len(add) == 0 {
		return nil
	}
	aliases := map[string]bool{}
	for _, e := range k.entries {
		aliases[strings.ToLower(e.alias)] = true
	}
	for _, c := range add {
		// keytool compares aliases case-insensitively. Host java add uses
		// the subject name with spaces replaced by underscores.
		alias := strings.ReplaceAll(certutil.StringifyPKIXName(c.Subject), " ", "_")
		base := alias
		for n := 2; aliases[strings.ToLower(alias)]; n++ {
			alias = fmt.Sprintf("%s-%d", base, n)
		}
		aliases[strings.ToLower(alias)] = true
		k.entries = append(k.entries, keystoreEntry{alias: alias, cert: c, when: time.Now()})
	}
	return s.save(k)
}

func (s offlineJavaStore) Remove(al allowlist.Allowlist) error {
	k, err := s.load()
	if err != nil {
		return err
	}
	var kept, removed []*x509.Certificate
	for i := range k.entries {
		if al.Matches(k.entries[i].cert) {
			kept = append(kept, k.entries[i].cert)
		} else {
			removed = append(removed, k.entries[i].cert)
		}
	}
	if finishAllowlist(al, "java", s.root.abs(s.path), kept, removed, nil, nil, nil) {
		return nil
	}
	if len(removed) == 0 {
		return nil
	}
	for i := range k.entries {
		if !al.Matches(k.entries[i].cert) {
			k.entries[i].cert = nil
		}
	}
	return s.save(k)
}

func (s offlineJavaStore) Backup() error {
	if DryRun() {
		reportDryRun("backup", "java", s.root.abs(s.path),
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", s.root.abs(s.path), backupParentDisplay(), s.backups, javaBackupFilename))
		return nil
	}
	return publishOfflineBackup(s.backups, func(dir string) error {
		return s.root.copyFile(s.path, filepath.Join(dir, javaBackupFilename))
	})
}

func (s offlineJavaStore) GetLatestBackup() (string, error) {
	return latestOfflineBackup(s.backups)
}

func (s offlineJavaStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	p := filepath.Join(backup, javaBackupFilename)
	if st, err := os.Stat(backup); err == nil && !st.IsDir() {
		p = backup
	}
	data, err := os.ReadFile(p) //nolint:gosec // a trustprune backup file
	if err != nil {
		return nil, err
	}
	k, err := parseKeystore(data, keystorePassword())
	if err != nil {
		return nil, err
	}
	return trustedEntries(k.certificates()), nil
}

// Restore replaces the offline Java keystore with the keystore saved in an
// offline backup of this root, or with the keystore file or backup directory
// at where.
func (s offlineJavaStore) Restore(where string) error {
	src := where
	if src == "" {
		var err error
		src, err = s.GetLatestBackup()
		if err != nil {
			return err
		}
		if src == "" {
			return errNoBackup("java", s.backups)
		}
	}
	p := src
	if st, err := os.Stat(src); err == nil && st.IsDir() {
		p = filepath.Join(src, javaBackupFilename)
	}
	data, err := os.ReadFile(p) //nolint:gosec // a trustprune backup file or a user-named keystore
	if err != nil {
		return fmt.Errorf("java backup %s: %w", src, err)
	}
	if _, err := parseKeystore(data, keystorePassword()); err != nil {
		return fmt.Errorf("restore source %s is not a valid Java keystore: %w", p, err)
	}
	if DryRun() {
		reportDryRun("restore", "java", s.root.abs(s.path))
		return nil
	}
	return s.root.writeFileAtomic(s.path, data, 0o644)
}
