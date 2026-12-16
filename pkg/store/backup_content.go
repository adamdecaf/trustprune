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
	"errors"
	"os"
	"path/filepath"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// ErrBackupNotHashable is returned by BackupContentHash for a store whose
// backups cannot be hashed from the saved copy (for example, the macOS
// backup holds only login-keychain exports, and an NSS copy would need
// certutil to open it).
var ErrBackupNotHashable = errors.New("this store's backups cannot be hashed from the copy")

// backupContentLister is implemented by stores that can compute, from a
// backup they created, the same entries StoreContentHash computes from the
// live store. The manifest then describes the bytes that were saved, not a
// later reading of the live store.
type backupContentLister interface {
	backupContentEntries(backup string) ([]backupTrustEntry, error)
}

// BackupContentHash returns the content hash and certificate count of the
// backup at backup, computed the way StoreContentHash computes them for the
// live store s. It returns ErrBackupNotHashable when s cannot do that.
func BackupContentHash(s Lister, id BackupIdentity, backup string) (string, int, error) {
	bl, ok := s.(backupContentLister)
	if !ok {
		return "", 0, ErrBackupNotHashable
	}
	entries, err := bl.backupContentEntries(backup)
	if err != nil {
		return "", 0, err
	}
	h, n := hashEntries(id, entries)
	return h, n, nil
}

// trustedEntries is the StoreContentHash entry list for a store without
// per-certificate trust: one "trusted" entry per certificate.
func trustedEntries(certs []*x509.Certificate) []backupTrustEntry {
	var out []backupTrustEntry
	for _, c := range certs {
		if c != nil {
			out = append(out, backupTrustEntry{fingerprint: certutil.GetHexSHA256Fingerprint(*c), state: "trusted"})
		}
	}
	return out
}

// bundleBackupEntries reads the PEM bundle name inside a backup directory the
// way List reads the live bundle.
func bundleBackupEntries(backup, name string) ([]backupTrustEntry, error) {
	certs, err := certutil.FromFile(filepath.Join(backup, name))
	if err != nil {
		return nil, err
	}
	return trustedEntries(certs), nil
}

func (certifiStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	return bundleBackupEntries(backup, certifiBackupFilename)
}

func (sslStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	return bundleBackupEntries(backup, sslBackupFilename)
}

func (s opensslStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	path, err := s.certPath()
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return bundleBackupEntries(backup, opensslBackupFilename)
	}
	certs, err := listOpenSSLDir(backup)
	if err != nil {
		return nil, err
	}
	return trustedEntries(certs), nil
}

// The .bck file is a byte copy of the keystore; list it the same way.
func (s javaStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	certs, err := javaStore{keystoreOverride: backup}.List(nil)
	if err != nil {
		return nil, err
	}
	return trustedEntries(certs), nil
}

// The FreeBSD backup holds copies of the two managed directories. Hash the
// store as it would be with those copies in place of the live directories;
// the base certctl directories are not part of the backup and are read live.
func (s freebsdStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	sub := map[string]string{}
	for _, m := range s.managedDirs() {
		sub[filepath.Clean(m.dir)] = filepath.Join(backup, m.name)
	}
	swap := func(dirs []string) []string {
		out := make([]string, len(dirs))
		for i, d := range dirs {
			if r, ok := sub[filepath.Clean(d)]; ok {
				out[i] = r
			} else {
				out[i] = d
			}
		}
		return out
	}
	c := s
	c.layout.trusted = swap(s.layout.trusted)
	c.layout.untrusted = swap(s.layout.untrusted)
	c.layout.addDir = sub[filepath.Clean(s.layout.addDir)]
	c.layout.distrustDir = sub[filepath.Clean(s.layout.distrustDir)]
	return c.backupTrustEntries()
}
