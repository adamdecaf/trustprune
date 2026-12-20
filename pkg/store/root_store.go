// Copyright 2026 Adam Shannon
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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/file"
)

var (
	errRootWriteNotSupported = errors.New("write operations are not yet supported with --root (currently supported for list and backup)")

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
// filesystem directory. It never reads or falls back to host paths.
func PlatformInRoot(root string) (Store, error) {
	canonRoot, err := ValidateRoot(root)
	if err != nil {
		return nil, err
	}
	return platformInCanonicalRoot(canonRoot)
}

func platformInCanonicalRoot(canonRoot string) (Store, error) {
	for _, ca := range cadirs {
		allPath, err := resolveInCanonicalRoot(canonRoot, ca.all)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		st, err := os.Stat(allPath) //nolint:gosec // resolved inside validated offline root
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if !st.Mode().IsRegular() {
			continue
		}
		s := offlineLinuxStore{root: canonRoot, all: allPath}
		if ca.dir != "" {
			d, derr := resolveInCanonicalRoot(canonRoot, ca.dir)
			if derr != nil && !errors.Is(derr, os.ErrNotExist) {
				return nil, derr
			}
			if derr == nil {
				if dst, serr := os.Stat(d); serr == nil && dst.IsDir() {
					s.dir = d
					s.blocklistGuest = ca.blocklist
				}
			}
		}
		return s, nil
	}
	return nil, storeNotFound("linux", "CA bundle", canonRoot, "no known Linux CA store layout found in root")
}

// ForAppInRoot opens app's trust store inside an offline root filesystem
// directory. An empty app (or "linux") selects the offline Linux platform
// store. It never falls back to host paths or host environment variables.
func ForAppInRoot(app, root string) (Store, error) {
	canonRoot, err := ValidateRoot(root)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(strings.TrimSpace(app))
	switch key {
	case "", "linux":
		return platformInCanonicalRoot(canonRoot)
	case "openssl":
		resolved, isDir, err := firstExistingInRoot(canonRoot, offlineOpenSSLPaths)
		if err != nil {
			return nil, err
		}
		if resolved == "" {
			return nil, storeNotFound("openssl", "CA bundle", canonRoot, "no OpenSSL CA bundle or cert directory found in root")
		}
		return offlineOpenSSLStore{root: canonRoot, path: resolved, isDir: isDir, backups: offlineBackupNamespace(canonRoot, opensslBackupDir)}, nil
	case "certifi":
		resolved, _, err := firstExistingInRoot(canonRoot, offlineCertifiPaths)
		if err != nil {
			return nil, err
		}
		if resolved == "" {
			return nil, storeNotFound("certifi", "CA bundle", canonRoot, "no certifi cacert.pem found in root")
		}
		return offlineFileStore{root: canonRoot, path: resolved, label: "certifi", file: certifiBackupFilename, backups: offlineBackupNamespace(canonRoot, certifiBackupDir)}, nil
	default:
		if !knownAppName(app) {
			return nil, unknownAppError(app)
		}
		return nil, fmt.Errorf("--root is not supported with --app %s (currently supported: platform/linux, openssl, certifi)", app)
	}
}

// firstExistingInRoot returns the resolved path of the first guest path that
// exists, and whether it is a directory. An escaping symlink is an error.
func firstExistingInRoot(canonRoot string, guestPaths []string) (string, bool, error) {
	for _, gp := range guestPaths {
		resolved, err := resolveInCanonicalRoot(canonRoot, gp)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", false, err
		}
		st, err := os.Stat(resolved) //nolint:gosec // resolved inside validated offline root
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
	root string
	all  string
	// dir is the CA source directory Backup mirrors, or "" when the root
	// has only the bundle.
	dir string
	// blocklistGuest is the guest path of the p11-kit blocklist, or "".
	blocklistGuest string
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
	return offlineBackupNamespace(s.root, linuxBackupDir)
}

func (s offlineLinuxStore) GetInfo() *Info {
	return &Info{
		Name: "linux-root",
		Path: s.all,
	}
}

func (s offlineLinuxStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	bs, err := readRootFile(s.root, s.all)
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
		bs, err := readRootFile(s.root, s.all)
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
		if b, err := resolveInCanonicalRoot(s.root, s.blocklistGuest); err == nil {
			if rel, rerr := filepath.Rel(s.dir, b); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				blocklistRel = filepath.ToSlash(rel)
			}
		}
	}
	var out []backupTrustEntry
	err := walkRootTree(s.root, s.dir, "", blocklistRel, &out)
	return out, err
}

// backupContentEntries hashes a backup Backup made with the same rules as
// backupTrustEntries.
func (s offlineLinuxStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	if s.dir == "" {
		return bundleBackupEntries(backup, filepath.Base(s.all))
	}
	blocklistRel := ""
	if s.blocklistGuest != "" {
		if b, err := resolveInCanonicalRoot(s.root, s.blocklistGuest); err == nil {
			if rel, rerr := filepath.Rel(s.dir, b); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				blocklistRel = filepath.ToSlash(rel)
			}
		}
	}
	return treeTrustEntries(backup, "", false, false, func(p string) string {
		if underSlashDir(p, backup, blocklistRel) {
			return "distrusted"
		}
		return "trusted"
	})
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

// walkRootTree collects trust entries of the directory at dirResolved inside
// root, keyed like treeTrustEntries.
func walkRootTree(root, dirResolved, rel, blocklistRel string, out *[]backupTrustEntry) error {
	entries, err := readRootDir(root, dirResolved)
	if err != nil {
		return err
	}
	for _, e := range entries {
		childRel := path.Join(rel, e.name)
		p := filepath.Join(dirResolved, e.name)
		switch {
		case e.isSymlink():
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateLink, childRel, []byte(e.target)), state: stateLink, uncounted: true})
		case e.isDir():
			if err := walkRootTree(root, p, childRel, blocklistRel, out); err != nil {
				return err
			}
		case e.mode.IsRegular():
			data, err := readRootFile(root, p)
			if err != nil {
				return err
			}
			*out = append(*out, backupTrustEntry{fingerprint: treeKey(stateFile, childRel, data), state: stateFile, uncounted: true})
			certs, _ := certutil.ParsePEM(data)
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
			entries, err := readRootDir(s.root, s.dir)
			if err != nil {
				return err
			}
			details := []string{fmt.Sprintf("mirror %s into %s/%s/<timestamp>", s.dir, backupParentDisplay(), ns)}
			for _, e := range entries {
				details = append(details, fmt.Sprintf("include %s", e.name))
			}
			reportDryRun("backup", "linux", s.dir, details...)
			return nil
		}
		reportDryRun("backup", "linux", s.all,
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", s.all, backupParentDisplay(), ns, filepath.Base(s.all)))
		return nil
	}
	return publishOfflineBackup(ns, func(dir string) error {
		if s.dir != "" {
			return mirrorRootDir(s.root, s.dir, dir)
		}
		return copyRootFile(s.root, s.all, filepath.Join(dir, filepath.Base(s.all)))
	})
}

func (s offlineLinuxStore) GetLatestBackup() (string, error) {
	return latestOfflineBackup(s.backups())
}

func (offlineLinuxStore) Add([]*x509.Certificate) error    { return errRootWriteNotSupported }
func (offlineLinuxStore) Remove(allowlist.Allowlist) error { return errRootWriteNotSupported }
func (offlineLinuxStore) Restore(string) error             { return errRootWriteNotSupported }
