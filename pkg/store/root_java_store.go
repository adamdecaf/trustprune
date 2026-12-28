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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

// offlineJavaStore is a Java cacerts keystore (JKS or PKCS#12) inside an
// offline root filesystem. It reads and writes the keystore in process, so it
// never runs keytool or sudo and never looks at the host JAVA_HOME or host
// Java installations.
type offlineJavaStore struct {
	root    *offlineRoot
	path    string // resolved keystore path relative to root
	backups string
	// guests are the guest paths, relative to the root, through which this
	// keystore was named or can be discovered. When such an entry is a
	// symlink, replacing the entry changes the keystore image consumers see.
	guests []string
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
	// javaBackupSourceName is the file inside an offline Java backup that
	// records the root-relative path of the keystore it was taken from.
	javaBackupSourceName = "source"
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

// suffixUnderRoot returns the part of the absolute host path override that
// follows the root directory root, as written, and reports whether override
// names a path inside root. root is a cleaned absolute path. The components
// of override that spell the root may use redundant separators or "."
// components, as in /tmp//image or /tmp/./image for the root /tmp/image.
// The suffix is not cleaned, so its ".." components stay for resolution
// inside the root in order. A path that names the root itself, or that does
// not spell the root before any other component, is not matched.
func suffixUnderRoot(root, override string) (string, bool) {
	if filepath.VolumeName(root) != filepath.VolumeName(override) {
		return "", false
	}
	want := rootComponents(root)
	i := len(filepath.VolumeName(override))
	matched := 0
	for matched < len(want) {
		for i < len(override) && os.IsPathSeparator(override[i]) {
			i++
		}
		if i == len(override) {
			return "", false
		}
		j := i
		for j < len(override) && !os.IsPathSeparator(override[j]) {
			j++
		}
		switch comp := override[i:j]; comp {
		case ".":
		case want[matched]:
			matched++
		default:
			return "", false
		}
		i = j
	}
	// The root must end at a component boundary, and a separator must
	// follow it so the override names something inside the root.
	if i == len(override) || !os.IsPathSeparator(override[i]) {
		return "", false
	}
	for i < len(override) && os.IsPathSeparator(override[i]) {
		i++
	}
	if i == len(override) {
		return "", false
	}
	return override[i:], true
}

// rootComponents splits a cleaned absolute path into its components below
// the volume and root separator.
func rootComponents(p string) []string {
	sep := func(r rune) bool {
		return r == '/' || (r == '\\' && filepath.Separator == '\\')
	}
	return strings.FieldsFunc(p[len(filepath.VolumeName(p)):], sep)
}

func javaInOpenRoot(o *offlineRoot, override string) (Store, error) {
	var resolved string
	var guests []string
	if strings.TrimSpace(override) != "" {
		guest := override
		if filepath.IsAbs(override) {
			// A host path under the root keeps its suffix as written, so
			// ".." components are resolved inside the root in order,
			// through any symlinks they follow, instead of being cleaned
			// away first.
			if suffix, ok := suffixUnderRoot(o.path, override); ok {
				guest = "/" + filepath.ToSlash(suffix)
			} else if rel, err := filepath.Rel(o.path, override); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				guest = "/" + filepath.ToSlash(rel)
			}
		}
		r, err := o.resolve(guest)
		if err != nil {
			return nil, fmt.Errorf("store/java: keystore %s in root %s: %w", override, o.path, err)
		}
		resolved = r
		// Keep the override as given, without cleaning it, so a link that
		// a ".." component steps back through is still walked later.
		guests = append(guests, strings.TrimPrefix(filepath.ToSlash(guest), "/"))
	} else {
		candidates := []string{offlineJavaDebianCacerts}
		if dir, err := o.resolve("/" + offlineJavaJVMDir); err == nil {
			if entries, err := o.readDir(dir); err == nil {
				names := make([]string, 0, len(entries))
				for _, e := range entries {
					// Regular files such as a README cannot hold a JVM.
					if e.isDir() {
						names = append(names, e.name)
						continue
					}
					if !e.isSymlink() {
						continue
					}
					// A symlink is kept only when it leads to a directory
					// inside the root. One that leaves the root is an error,
					// as elsewhere in offline roots. A broken link, a link
					// loop, or a link to a file is skipped.
					target, err := o.resolve("/" + offlineJavaJVMDir + "/" + e.name)
					if err != nil {
						if errors.Is(err, ErrRootEscape) {
							return nil, fmt.Errorf("store/java: %s/%s in root %s: %w", offlineJavaJVMDir, e.name, o.path, err)
						}
						continue
					}
					if st, err := o.root.Stat(target); err == nil && st.IsDir() {
						names = append(names, e.name)
					}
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
				if resolved == "" {
					resolved = r
				}
				if r == resolved {
					guests = append(guests, strings.TrimPrefix(gp, "/"))
				}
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
	// Each keystore in the root gets its own backup folder, named by its
	// resolved root-relative path, so a backup of one keystore never counts
	// as a backup of another and --keep prunes only that keystore's backups.
	sum := sha256.Sum256([]byte(filepath.ToSlash(resolved)))
	ns := filepath.Join(offlineBackupNamespace(o.path, javaBackupDir), hex.EncodeToString(sum[:8]))
	return offlineJavaStore{root: o, path: resolved, backups: ns, guests: guests}, nil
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
		path := s.root.abs(s.path)
		switch {
		case errors.Is(err, errKeystorePassword):
			return nil, javaKeystorePasswordError(path)
		case errors.Is(err, errKeystoreFormat):
			return nil, javaKeystoreFormatError(path)
		}
		return nil, fmt.Errorf("store/java: keystore %s: %w", path, err)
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

// lockWrites takes the root write lock shared by offline writes, so
// overlapping runs cannot load the same keystore and then overwrite each
// other's changes.
func (s offlineJavaStore) lockWrites() (func(), error) {
	return lockOfflineRootWrites(s.root)
}

func (s offlineJavaStore) Add(certs []*x509.Certificate) error {
	if !DryRun() {
		unlock, err := s.lockWrites()
		if err != nil {
			return err
		}
		defer unlock()
	}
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
	aliases, err := occupiedKeystoreAliases(k)
	if err != nil {
		return err
	}
	for _, c := range add {
		// keytool compares aliases case-insensitively, the way Java
		// lower-cases them. Host java add uses the subject name with
		// spaces replaced by underscores.
		alias := strings.ReplaceAll(certutil.StringifyPKIXName(c.Subject), " ", "_")
		base := alias
		for n := 2; aliases[javaLowerCase(alias)]; n++ {
			alias = fmt.Sprintf("%s-%d", base, n)
		}
		aliases[javaLowerCase(alias)] = true
		k.entries = append(k.entries, keystoreEntry{alias: alias, cert: c, when: time.Now()})
	}
	return s.save(k)
}

func (s offlineJavaStore) Remove(al allowlist.Allowlist) error {
	if !DryRun() {
		unlock, err := s.lockWrites()
		if err != nil {
			return err
		}
		defer unlock()
	}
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
		if err := s.root.copyFile(s.path, filepath.Join(dir, javaBackupFilename)); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, javaBackupSourceName), []byte(filepath.ToSlash(s.path)+"\n"), 0o600)
	})
}

// GetLatestBackup returns the newest offline backup of this keystore in this
// root, or "" when there is none. Backups of other keystores in the same
// root are in other folders, and a backup whose recorded source is another
// keystore is skipped.
func (s offlineJavaStore) GetLatestBackup() (string, error) {
	home := file.HomeDir()
	if home == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	dir := filepath.Join(primaryBackupParent(home), s.backups)
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("getLatestBackup: error getting offline backup directory %s, err=%w", s.backups, err)
	}
	type cand struct {
		name string
		key  int64
	}
	var cands []cand
	for _, e := range ents {
		key, ok := backupNameKey(e.Name())
		if !ok || !e.IsDir() {
			continue
		}
		cands = append(cands, cand{e.Name(), key})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].key != cands[j].key {
			return cands[i].key > cands[j].key
		}
		return cands[i].name > cands[j].name
	})
	for _, c := range cands {
		p := filepath.Join(dir, c.name)
		recorded, err := readOfflineJavaBackupSource(p)
		if err != nil {
			return "", err
		}
		if recorded == "" || recorded == filepath.ToSlash(s.path) {
			return p, nil
		}
	}
	return "", nil
}

// readJavaBackupSource returns the root-relative keystore path recorded in an
// offline Java backup directory, or "" when the backup records none.
func readOfflineJavaBackupSource(backup string) (string, error) {
	b, err := os.ReadFile(filepath.Join(backup, javaBackupSourceName)) //nolint:gosec // a sidecar inside a trustprune backup
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return sourceRecordPath(b), nil
}

// checkJavaBackupSource refuses an offline Java backup recorded for another
// keystore in the root, unless --force is set. A backup directory without a
// recorded source, or a keystore file named directly, is accepted.
func (s offlineJavaStore) checkJavaBackupSource(src string) error {
	// Look the source record up by the resolved backup path, so a symlink
	// alias of a recorded backup, whatever its name, is checked too.
	if resolved, err := filepath.EvalSymlinks(src); err == nil {
		src = resolved
	}
	dir := src
	if st, err := os.Stat(src); err != nil || !st.IsDir() {
		if filepath.Base(src) != javaBackupFilename {
			return nil
		}
		dir = filepath.Dir(src)
	}
	recorded, err := readOfflineJavaBackupSource(dir)
	if err != nil {
		return fmt.Errorf("reading source of java backup %s: %w", src, err)
	}
	if recorded == "" || recorded == filepath.ToSlash(s.path) || ForceRestore() {
		return nil
	}
	return fmt.Errorf("refusing restore: java backup %s was taken from %s in the root, not %s; pass --force to restore it into a different keystore", src, recorded, filepath.ToSlash(s.path))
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
	if err := s.checkJavaBackupSource(src); err != nil {
		return err
	}
	if DryRun() {
		reportDryRun("restore", "java", s.root.abs(s.path))
		return nil
	}
	unlock, err := s.lockWrites()
	if err != nil {
		return err
	}
	defer unlock()
	return s.root.writeFileAtomic(s.path, data, 0o644)
}

// occupiedKeystoreAliases returns the aliases Java would find in k, keyed by
// javaLowerCase: trusted-certificate entries, preserved JKS private-key and
// secret-key entries, and PKCS#12 bags that are not trusted certificates.
func occupiedKeystoreAliases(k *parsedKeystore) (map[string]bool, error) {
	aliases := map[string]bool{}
	for _, e := range k.entries {
		if e.cert != nil {
			aliases[javaLowerCase(e.alias)] = true
		}
	}
	if k.format == keystoreJKS {
		for _, raw := range k.others {
			alias, err := jksOtherAlias(raw)
			if err != nil {
				return nil, fmt.Errorf("reading alias of preserved keystore entry: %w", err)
			}
			aliases[javaLowerCase(alias)] = true
		}
	}
	if k.format == keystorePKCS12 && k.p12 != nil {
		slots, err := pkcs12Slots(k, k.p12)
		if err != nil {
			return nil, err
		}
		for _, slot := range slots {
			if slot.entry < 0 {
				aliases[javaLowerCase(slot.alias)] = true
			}
		}
	}
	return aliases, nil
}
