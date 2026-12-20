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
	"fmt"
	"os"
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
		if st.IsDir() {
			continue
		}
		dirPath := ""
		if ca.dir != "" {
			d, derr := resolveInCanonicalRoot(canonRoot, ca.dir)
			if derr != nil && !errors.Is(derr, os.ErrNotExist) {
				return nil, derr
			}
			if derr == nil {
				if dst, serr := os.Stat(d); serr == nil && dst.IsDir() {
					dirPath = d
				}
			}
		}
		return offlineLinuxStore{
			root: canonRoot,
			all:  allPath,
			dir:  dirPath,
		}, nil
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
		resolved, err := firstExistingInRoot(canonRoot, offlineOpenSSLPaths)
		if err != nil {
			return nil, err
		}
		if resolved == "" {
			return nil, storeNotFound("openssl", "CA bundle", canonRoot, "no OpenSSL CA bundle or cert directory found in root")
		}
		return offlineReadOnlyStore{inner: opensslStore{path: resolved}}, nil
	case "certifi":
		resolved, err := firstExistingInRoot(canonRoot, offlineCertifiPaths)
		if err != nil {
			return nil, err
		}
		if resolved == "" {
			return nil, storeNotFound("certifi", "CA bundle", canonRoot, "no certifi cacert.pem found in root")
		}
		return offlineReadOnlyStore{inner: certifiStore{path: resolved}}, nil
	default:
		if !knownAppName(app) {
			return nil, unknownAppError(app)
		}
		return nil, fmt.Errorf("--root is not supported with --app %s (currently supported: platform/linux, openssl, certifi)", app)
	}
}

func firstExistingInRoot(canonRoot string, guestPaths []string) (string, error) {
	for _, gp := range guestPaths {
		resolved, err := resolveInCanonicalRoot(canonRoot, gp)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", err
		}
		return resolved, nil
	}
	return "", nil
}

// offlineLinuxStore is a read/backup-only view of a Linux platform trust store
// inside an offline root filesystem.
type offlineLinuxStore struct {
	root string
	all  string
	dir  string
}

var (
	_ Store    = offlineLinuxStore{}
	_ Lister   = offlineLinuxStore{}
	_ Modifier = offlineLinuxStore{}
	_ Saver    = offlineLinuxStore{}
	_ Informer = offlineLinuxStore{}
)

func (s offlineLinuxStore) GetInfo() *Info {
	return &Info{
		Name: "linux-root",
		Path: s.all,
	}
}

func (s offlineLinuxStore) List(_ *ListOptions) ([]*x509.Certificate, error) {
	bs, err := os.ReadFile(s.all)
	if err != nil {
		return nil, err
	}
	return certutil.ParsePEM(bs)
}

func (s offlineLinuxStore) Backup() error {
	if DryRun() {
		if s.dir != "" {
			names, err := listDirBasenames(s.dir)
			if err != nil {
				return err
			}
			details := []string{fmt.Sprintf("mirror %s into %s/%s/<timestamp>", s.dir, backupParentDisplay(), linuxBackupDir)}
			for _, name := range names {
				details = append(details, fmt.Sprintf("include %s", name))
			}
			reportDryRun("backup", "linux", s.dir, details...)
			return nil
		}
		reportDryRun("backup", "linux", s.all,
			fmt.Sprintf("copy %s into %s/%s/<timestamp>/%s", s.all, backupParentDisplay(), linuxBackupDir, filepath.Base(s.all)))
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
	if s.dir != "" {
		if err := file.MirrorDir(s.dir, dir); err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
		return nil
	}
	dst := filepath.Join(dir, filepath.Base(s.all))
	if err := file.CopyFile(s.all, dst); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	return nil
}

func (s offlineLinuxStore) GetLatestBackup() (string, error) {
	dir, err := getLatestStoreBackup(linuxBackupDir)
	if err != nil {
		return "", fmt.Errorf("getLatestBackup: error getting linux backup directory, err=%w", err)
	}
	return dir, nil
}

func (offlineLinuxStore) Add([]*x509.Certificate) error    { return errRootWriteNotSupported }
func (offlineLinuxStore) Remove(allowlist.Allowlist) error { return errRootWriteNotSupported }
func (offlineLinuxStore) Restore(string) error             { return errRootWriteNotSupported }

// offlineReadOnlyStore wraps an existing store (openssl, certifi) opened
// inside an offline root so List and Backup work while write methods refuse
// explicitly until Part 2 wires offline writes.
type offlineReadOnlyStore struct {
	inner Store
}

var (
	_ Store               = offlineReadOnlyStore{}
	_ backupContentLister = offlineReadOnlyStore{}
)

func (s offlineReadOnlyStore) List(opts *ListOptions) ([]*x509.Certificate, error) {
	return s.inner.List(opts)
}
func (s offlineReadOnlyStore) Backup() error                    { return s.inner.Backup() }
func (s offlineReadOnlyStore) GetLatestBackup() (string, error) { return s.inner.GetLatestBackup() }
func (s offlineReadOnlyStore) GetInfo() *Info                   { return s.inner.GetInfo() }
func (offlineReadOnlyStore) Add([]*x509.Certificate) error      { return errRootWriteNotSupported }
func (offlineReadOnlyStore) Remove(allowlist.Allowlist) error   { return errRootWriteNotSupported }
func (offlineReadOnlyStore) Restore(string) error               { return errRootWriteNotSupported }

func (s offlineReadOnlyStore) backupContentEntries(backup string) ([]backupTrustEntry, error) {
	if bl, ok := s.inner.(backupContentLister); ok {
		return bl.backupContentEntries(backup)
	}
	return nil, ErrBackupNotHashable
}
