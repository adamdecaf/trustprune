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
	"path"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

var (
	errRootWriteNotSupported = errors.New("write operations are not yet supported with --root for this store (currently supported for the Linux platform store, openssl, and java)")

	offlineOpenSSLPaths = []string{
		"/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu/Alpine
		"/etc/pki/tls/certs/ca-bundle.crt",   // RHEL/CentOS/Fedora
		"/etc/ssl/certs",                     // hashed cert directory
	}

	offlineCertifiPaths = []string{
		"/usr/lib/python3/dist-packages/certifi/cacert.pem",
		"/usr/local/lib/python3/dist-packages/certifi/cacert.pem",
	}
)

// offlineBackupNamespace returns the backup directory name for store backups
// taken from the offline root canonRoot: roots/<id>/<store>, where <id> is
// the first 16 hex digits of the SHA-256 of the canonical root path. It is
// separate from the host store backup directories, so a host restore, or the
// backup check before a host allowlist, never picks an offline backup. Each
// root has its own namespace, so --if-changed and --keep compare and prune
// only backups of the same root.
func offlineBackupNamespace(canonRoot, store string) string {
	sum := sha256.Sum256([]byte(canonRoot))
	return filepath.Join("roots", hex.EncodeToString(sum[:8]), store)
}

// latestOfflineBackup returns the newest backup in the offline namespace, or
// "" when there is none.
func latestOfflineBackup(namespace string) (string, error) {
	home := file.HomeDir()
	if home == "" {
		return "", fmt.Errorf("home directory is unavailable")
	}
	// Only completed backups carry a backup name; a staging directory left
	// by an interrupted copy is skipped.
	dir, err := latestNamedBackup(filepath.Join(primaryBackupParent(home), namespace))
	if err != nil {
		return "", fmt.Errorf("getLatestBackup: error getting offline backup directory %s, err=%w", namespace, err)
	}
	return dir, nil
}

// PlatformInRoot opens the Linux platform trust store inside an offline root
// filesystem directory. It never reads or falls back to host paths. The
// returned store holds the offline root open; call CloseOfflineRoot when
// done with it.
func PlatformInRoot(root string) (Store, error) {
	o, err := openOfflineRoot(root)
	if err != nil {
		return nil, err
	}
	s, err := platformInOpenRoot(o)
	if err != nil {
		_ = o.Close()
		return nil, err
	}
	return s, nil
}

func platformInOpenRoot(o *offlineRoot) (Store, error) {
	for _, ca := range cadirs {
		allRel, err := o.resolve(ca.all)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		st, err := o.root.Stat(allRel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if !st.Mode().IsRegular() {
			continue
		}
		s := offlineLinuxStore{root: o, all: &allRel}
		if ca.dir != "" {
			d, derr := o.resolve(ca.dir)
			if derr != nil && !errors.Is(derr, os.ErrNotExist) {
				return nil, derr
			}
			if derr == nil {
				if dst, serr := o.root.Stat(d); serr == nil && dst.IsDir() {
					s.dir = d
					s.blocklistGuest = ca.blocklist
				}
			}
		}
		return s, nil
	}
	// A Debian/Ubuntu/Alpine root whose bundle is missing, for example
	// after an interrupted rebuild removed a dangling bundle symlink
	// before publishing the new bundle, can still be opened when its
	// certificate directory and CA source directory exist, so a retry can
	// recreate the bundle.
	if s, ok := o.debianStoreWithoutBundle(); ok {
		return s, nil
	}
	return nil, storeNotFound("linux", "CA bundle", o.path, "no known Linux CA store layout found in root")
}

// debianStoreWithoutBundle returns a Debian-style offline store for a root
// with no readable bundle, when /etc/ssl/certs and
// /usr/share/ca-certificates are directories and the root has no p11-kit
// layout.
func (o *offlineRoot) debianStoreWithoutBundle() (offlineLinuxStore, bool) {
	isDir := func(guest string) (string, bool) {
		rel, err := o.resolve(guest)
		if err != nil {
			return "", false
		}
		st, err := o.root.Stat(rel)
		return rel, err == nil && st.IsDir()
	}
	for _, p11 := range []string{"/etc/pki/ca-trust", "/etc/ca-certificates"} {
		if _, ok := isDir(p11); ok {
			return offlineLinuxStore{}, false
		}
	}
	etcRel, ok := isDir("/" + debianEtcCertDir)
	if !ok {
		return offlineLinuxStore{}, false
	}
	dirRel, ok := isDir("/" + debianCertsDir)
	if !ok {
		return offlineLinuxStore{}, false
	}
	allRel := path.Join(etcRel, debianBundleName)
	return offlineLinuxStore{root: o, all: &allRel, dir: dirRel}, true
}

// ForAppInRoot opens app's trust store inside an offline root filesystem
// directory. An empty app (or "linux") selects the offline Linux platform
// store. It never falls back to host paths or host environment variables.
// The returned store holds the offline root open; call CloseOfflineRoot when
// done with it.
func ForAppInRoot(app, root string) (Store, error) {
	key := strings.ToLower(strings.TrimSpace(app))
	switch key {
	case "", "linux", "openssl", "certifi":
	case "java":
		o, err := openOfflineRoot(root)
		if err != nil {
			return nil, err
		}
		js, err := javaInOpenRoot(o, "")
		if err != nil {
			_ = o.Close()
			return nil, err
		}
		return js, nil
	default:
		if !knownAppName(app) {
			return nil, unknownAppError(app)
		}
		return nil, fmt.Errorf("--root is not supported with --app %s (currently supported: platform/linux, openssl, certifi, java)", app)
	}
	o, err := openOfflineRoot(root)
	if err != nil {
		return nil, err
	}
	s, err := forAppInOpenRoot(key, o)
	if err != nil {
		_ = o.Close()
		return nil, err
	}
	return s, nil
}

func forAppInOpenRoot(key string, o *offlineRoot) (Store, error) {
	switch key {
	case "", "linux":
		return platformInOpenRoot(o)
	case "openssl":
		resolved, isDir, err := firstExistingInRoot(o, offlineOpenSSLPaths)
		if err != nil {
			return nil, err
		}
		if resolved == "" {
			return nil, storeNotFound("openssl", "CA bundle", o.path, "no OpenSSL CA bundle or cert directory found in root")
		}
		return offlineOpenSSLStore{root: o, path: resolved, isDir: isDir, backups: offlineBackupNamespace(o.path, opensslBackupDir)}, nil
	default: // certifi
		resolved, _, err := firstExistingInRoot(o, offlineCertifiPaths)
		if err != nil {
			return nil, err
		}
		if resolved == "" {
			return nil, storeNotFound("certifi", "CA bundle", o.path, "no certifi cacert.pem found in root")
		}
		return offlineFileStore{root: o, path: resolved, label: "certifi", file: certifiBackupFilename, backups: offlineBackupNamespace(o.path, certifiBackupDir)}, nil
	}
}

// CloseOfflineRoot releases the offline root directory handle held by a
// store returned by PlatformInRoot or ForAppInRoot. It does nothing for any
// other store.
func CloseOfflineRoot(s Store) error {
	if c, ok := s.(interface{ closeRoot() error }); ok {
		return c.closeRoot()
	}
	return nil
}

// firstExistingInRoot returns the resolved relative path of the first guest
// path that exists, and whether it is a directory. An escaping symlink is an
// error.
func firstExistingInRoot(o *offlineRoot, guestPaths []string) (string, bool, error) {
	for _, gp := range guestPaths {
		resolved, err := o.resolve(gp)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", false, err
		}
		st, err := o.root.Stat(resolved)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", false, err
		}
		return resolved, st.IsDir(), nil
	}
	return "", false, nil
}

// offlineLinuxStore is a read/backup-only view of a Linux platform trust store
// inside an offline root filesystem.
type offlineLinuxStore struct {
	root *offlineRoot
	// all is the resolved bundle path relative to root. It is shared by
	// copies of the store, so a rebuild that replaces a bundle symlink with
	// a regular bundle can point later reads at the bundle path.
	all *string
	// dir is the resolved CA source directory Backup mirrors, relative to
	// root, or "" when the root has only the bundle.
	dir string
	// blocklistGuest is the guest path of the p11-kit blocklist, or "".
	blocklistGuest string
}

// bundlePath returns the resolved bundle path relative to the root.
func (s offlineLinuxStore) bundlePath() string {
	if s.all == nil {
		return ""
	}
	return *s.all
}

var (
	_ Store               = offlineLinuxStore{}
	_ Lister              = offlineLinuxStore{}
	_ Modifier            = offlineLinuxStore{}
	_ Saver               = offlineLinuxStore{}
	_ Informer            = offlineLinuxStore{}
	_ backupTrustLister   = offlineLinuxStore{}
	_ backupContentLister = offlineLinuxStore{}
)

func (s offlineLinuxStore) backups() string {
	return offlineBackupNamespace(s.root.path, linuxBackupDir)
}

func (s offlineLinuxStore) GetInfo() *Info {
	return &Info{
		Name: "linux-root",
		Path: s.root.abs(s.bundlePath()),
	}
}

func (s offlineLinuxStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	bs, err := s.root.readFile(s.bundlePath())
	if err != nil {
		return nil, err
	}
	return certutil.ParsePEM(bs)
}

// backupTrustEntries describes what Backup copies: the mirrored CA source
// directory, or the bundle when the root has no source directory. Symlinks
// are recorded by their link text, as the backup copies them.
func (s offlineLinuxStore) backupTrustEntries() ([]backupTrustEntry, error) {
	if s.dir == "" {
		bs, err := s.root.readFile(s.bundlePath())
		if err != nil {
			return nil, err
		}
		certs, err := certutil.ParsePEM(bs)
		if err != nil {
			return nil, err
		}
		return trustedEntries(certs), nil
	}
	blocklistRel := ""
	if s.blocklistGuest != "" {
		if b, err := s.root.resolve(s.blocklistGuest); err == nil {
			if rel, ok := relUnder(s.dir, b); ok {
				blocklistRel = rel
			}
		}
	}
	var out []backupTrustEntry
	if err := s.root.walkTree(s.dir, "", blocklistRel, &out); err != nil {
		return nil, err
	}
	local, conf, err := s.backupExtraEntries()
	return append(append(out, local...), conf...), err
}

// backupContentEntries hashes a backup Backup made with the same rules as
// backupTrustEntries.
func (s offlineLinuxStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	if s.dir == "" {
		return bundleBackupEntries(backup, path.Base(s.bundlePath()))
	}
	blocklistRel := ""
	if s.blocklistGuest != "" {
		if b, err := s.root.resolve(s.blocklistGuest); err == nil {
			if rel, ok := relUnder(s.dir, b); ok {
				blocklistRel = rel
			}
		}
	}
	var scanSkip func(string) bool
	if has, err := debianBackupHasSidecars(backup); err != nil {
		return nil, err
	} else if has {
		// Skip the sidecars that record the other trust sources; they
		// are hashed separately below.
		scanSkip = isDebianBackupSidecar
	}
	out, err := treeTrustEntriesExcept(backup, "", false, false, scanSkip, func(p string) string {
		if underSlashDir(p, backup, blocklistRel) {
			return "distrusted"
		}
		return "trusted"
	})
	if err != nil {
		return nil, err
	}
	local, conf, err := debianBackupExtraContentEntries(backup)
	return append(append(out, local...), conf...), err
}

func underSlashDir(p, base, rel string) bool {
	if rel == "" {
		return false
	}
	r, err := filepath.Rel(base, p)
	if err != nil {
		return false
	}
	r = filepath.ToSlash(r)
	return r == rel || strings.HasPrefix(r, rel+"/")
}

// walkTree collects trust entries of the directory at the resolved relative
// path dir, keyed like treeTrustEntries.
func (o *offlineRoot) walkTree(dir, rel, blocklistRel string, out *[]backupTrustEntry) error {
	entries, err := o.readDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		childRel := path.Join(rel, e.name)
		p := path.Join(dir, e.name)
		switch {
		case e.isSymlink():
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateLink, childRel, []byte(e.target)), state: stateLink, uncounted: true})
		case e.isDir():
			if err := o.walkTree(p, childRel, blocklistRel, out); err != nil {
				return err
			}
		case e.mode.IsRegular():
			data, err := o.readFile(p)
			if err != nil {
				return err
			}
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateFile, childRel, data), state: stateFile, uncounted: true})
			certs, _ := certutil.Decode(data)
			state := ""
			for _, c := range certs {
				if c == nil {
					continue
				}
				if state == "" {
					state = "trusted"
					if blocklistRel != "" && (childRel == blocklistRel || strings.HasPrefix(childRel, blocklistRel+"/")) {
						state = "distrusted"
					}
				}
				*out = append(*out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: state})
			}
		}
	}
	return nil
}

func (s offlineLinuxStore) Backup() error {
	ns := s.backups()
	if DryRun() {
		if s.dir != "" {
			entries, err := s.root.readDir(s.dir)
			if err != nil {
				return err
			}
			details := []string{fmt.Sprintf("mirror %s into %s/%s/<timestamp>", s.root.abs(s.dir), backupParentDisplay(), ns)}
			for _, e := range entries {
				details = append(details, fmt.Sprintf("include %s", e.name))
			}
			reportDryRun("backup", "linux", s.root.abs(s.dir), details...)
			return nil
		}
		reportDryRun("backup", "linux", s.root.abs(s.bundlePath()),
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", s.root.abs(s.bundlePath()), backupParentDisplay(), ns, path.Base(s.bundlePath())))
		return nil
	}
	// Hold the root write lock so the mirrored tree and the sidecars all
	// come from one trust state.
	unlock, err := lockOfflineRootWrites(s.root)
	if err != nil {
		return err
	}
	defer unlock()
	return publishOfflineBackup(ns, func(dir string) error {
		if s.dir != "" {
			if err := s.root.mirrorDir(s.dir, dir); err != nil {
				return err
			}
			return s.writeBackupExtras(dir)
		}
		return s.root.copyFile(s.bundlePath(), filepath.Join(dir, path.Base(s.bundlePath())))
	})
}

func (s offlineLinuxStore) GetLatestBackup() (string, error) {
	return latestOfflineBackup(s.backups())
}

func (s offlineLinuxStore) closeRoot() error { return s.root.Close() }

// relUnder returns the slash-separated path of rel relative to dir, both
// resolved paths relative to the same root, and whether rel is dir or
// inside it.
func relUnder(dir, rel string) (string, bool) {
	if rel == dir {
		return ".", true
	}
	if dir == "." {
		return rel, true
	}
	if strings.HasPrefix(rel, dir+"/") {
		return strings.TrimPrefix(rel, dir+"/"), true
	}
	return "", false
}

// OfflineStore is implemented by stores opened inside an offline root
// filesystem. Their paths are used as recorded, without host symlink
// resolution.
type OfflineStore interface {
	offlineStore()
}

func (offlineLinuxStore) offlineStore()   {}
func (offlineOpenSSLStore) offlineStore() {}
func (offlineFileStore) offlineStore()    {}

// NewOfflineBackupIdentity is NewBackupIdentity for an offline store: the
// path is cleaned but not resolved through host symlinks.
func NewOfflineBackupIdentity(storeType, storePath string) BackupIdentity {
	typ := strings.ToLower(strings.TrimSpace(storeType))
	if storePath == "" {
		return BackupIdentity{Type: typ}
	}
	return BackupIdentity{Type: typ, Path: filepath.Clean(storePath)}
}
