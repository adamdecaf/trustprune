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
	"crypto/x509"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// offlineOpenSSLStore is a read/backup-only view of the OpenSSL trust store
// inside an offline root: a PEM bundle, or the hashed cert directory
// /etc/ssl/certs when the root has no bundle.
type offlineOpenSSLStore struct {
	root    *offlineRoot
	path    string
	isDir   bool
	backups string
}

// offlineFileStore is a read/backup-only view of a single PEM bundle inside
// an offline root, used for certifi.
type offlineFileStore struct {
	root    *offlineRoot
	path    string
	label   string
	file    string
	backups string
}

var (
	_ Store               = offlineOpenSSLStore{}
	_ Lister              = offlineOpenSSLStore{}
	_ Modifier            = offlineOpenSSLStore{}
	_ Saver               = offlineOpenSSLStore{}
	_ Informer            = offlineOpenSSLStore{}
	_ backupTrustLister   = offlineOpenSSLStore{}
	_ backupContentLister = offlineOpenSSLStore{}

	_ Store               = offlineFileStore{}
	_ Lister              = offlineFileStore{}
	_ Modifier            = offlineFileStore{}
	_ Saver               = offlineFileStore{}
	_ Informer            = offlineFileStore{}
	_ backupContentLister = offlineFileStore{}
)

func (s offlineOpenSSLStore) GetInfo() *Info {
	return &Info{Name: "openssl-root", Path: s.root.abs(s.path)}
}

// opensslDirCerts lists the certificates of the guest cert directory at
// dirResolved. Each child is resolved with guest-root semantics, so a child
// symlink that names an absolute guest path is read inside the root, and one
// that leaves the root is an error. The resolved file is then read through
// an os.Root on the offline root.
func (s offlineOpenSSLStore) opensslDirCerts(dirRel string) ([]*x509.Certificate, error) {
	entries, err := s.root.readDir(dirRel)
	if err != nil {
		return nil, err
	}
	var names []rootEntry
	for _, e := range entries {
		if !strings.HasSuffix(e.name, ".pem") && !strings.HasSuffix(e.name, ".crt") {
			continue
		}
		if e.isDir() {
			continue
		}
		if strings.HasSuffix(e.name, ".pem") && e.isSymlink() && opensslAliasTarget(e.target) {
			continue
		}
		names = append(names, e)
	}
	sortRootEntries(names)
	var certs []*x509.Certificate
	for _, e := range names {
		target, err := s.root.childPath(dirRel, e.name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", s.root.abs(path.Join(dirRel, e.name)), err)
		}
		data, err := s.root.readFile(target)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", s.root.abs(path.Join(dirRel, e.name)), err)
		}
		got, err := certutil.ParsePEM(data)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", s.root.abs(path.Join(dirRel, e.name)), err)
		}
		certs = append(certs, got...)
	}
	return certs, nil
}

// opensslAliasTarget reports whether a .pem symlink with link text target in
// a cert directory is a certhash alias of a sibling .crt, like
// isCerthashAliasPEM.
func opensslAliasTarget(target string) bool {
	return filepath.Dir(target) == "." && strings.HasSuffix(target, ".crt")
}

func sortRootEntries(es []rootEntry) {
	for i := 1; i < len(es); i++ {
		for j := i; j > 0 && es[j].name < es[j-1].name; j-- {
			es[j], es[j-1] = es[j-1], es[j]
		}
	}
}

func (s offlineOpenSSLStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	if s.isDir {
		return s.opensslDirCerts(s.path)
	}
	data, err := s.root.readFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.root.abs(s.path), err)
	}
	return certutil.ParsePEM(data)
}

// backupTrustEntries hashes what Backup copies: the cert directory tree,
// with symlinks recorded by their link text, or the bundle's certificates.
func (s offlineOpenSSLStore) backupTrustEntries() ([]backupTrustEntry, error) {
	if !s.isDir {
		certs, err := s.List(nil)
		if err != nil {
			return nil, err
		}
		return trustedEntries(certs), nil
	}
	var out []backupTrustEntry
	err := s.root.walkOpenSSLDir(s.path, "", &out)
	return out, err
}

func (s offlineOpenSSLStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	if !s.isDir {
		return bundleBackupEntries(backup, opensslBackupFilename)
	}
	return treeTrustEntries(backup, "", false, false, func(string) string { return "trusted" })
}

func (s offlineOpenSSLStore) Backup() error {
	if DryRun() {
		if s.isDir {
			entries, err := s.root.readDir(s.path)
			if err != nil {
				return err
			}
			details := []string{fmt.Sprintf("mirror %s into %s/%s/<timestamp>", s.root.abs(s.path), backupParentDisplay(), s.backups)}
			for _, e := range entries {
				details = append(details, fmt.Sprintf("include %s", e.name))
			}
			reportDryRun("backup", "openssl", s.root.abs(s.path), details...)
			return nil
		}
		reportDryRun("backup", "openssl", s.root.abs(s.path),
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", s.root.abs(s.path), backupParentDisplay(), s.backups, opensslBackupFilename),
			"record the bundle path in source")
		return nil
	}
	created, err := publishOfflineBackupPath(s.backups, func(dir string) error {
		if s.isDir {
			return s.root.mirrorOpenSSLDir(s.path, dir)
		}
		if err := s.root.copyFile(s.path, filepath.Join(dir, opensslBackupFilename)); err != nil {
			return err
		}
		return writeOpenSSLBackupSource(dir, s.root.abs(s.path))
	})
	if err != nil || s.isDir || created == "" {
		return err
	}
	return writeOfflineBundleMarker(created)
}

func (s offlineOpenSSLStore) GetLatestBackup() (string, error) {
	return latestOfflineBackup(s.backups)
}

func (s offlineOpenSSLStore) closeRoot() error { return s.root.Close() }

func (offlineOpenSSLStore) Add([]*x509.Certificate) error    { return errRootWriteNotSupported }
func (offlineOpenSSLStore) Remove(allowlist.Allowlist) error { return errRootWriteNotSupported }
func (offlineOpenSSLStore) Restore(string) error             { return errRootWriteNotSupported }

func (s offlineFileStore) GetInfo() *Info {
	return &Info{Name: s.label + "-root", Path: s.root.abs(s.path)}
}

func (s offlineFileStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	data, err := s.root.readFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.root.abs(s.path), err)
	}
	return certutil.ParsePEM(data)
}

func (s offlineFileStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	return bundleBackupEntries(backup, s.file)
}

func (s offlineFileStore) Backup() error {
	if DryRun() {
		reportDryRun("backup", s.label, s.root.abs(s.path),
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", s.root.abs(s.path), backupParentDisplay(), s.backups, s.file))
		return nil
	}
	return publishOfflineBackup(s.backups, func(dir string) error {
		if err := s.root.copyFile(s.path, filepath.Join(dir, s.file)); err != nil {
			return err
		}
		return writeCertifiBackupSource(dir, s.root.abs(s.path))
	})
}

func (s offlineFileStore) GetLatestBackup() (string, error) {
	return latestOfflineBackup(s.backups)
}

func (s offlineFileStore) closeRoot() error { return s.root.Close() }

func (offlineFileStore) Add([]*x509.Certificate) error    { return errRootWriteNotSupported }
func (offlineFileStore) Remove(allowlist.Allowlist) error { return errRootWriteNotSupported }
func (offlineFileStore) Restore(string) error             { return errRootWriteNotSupported }
