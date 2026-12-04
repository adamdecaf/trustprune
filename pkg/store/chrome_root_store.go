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
	_ "embed"
	"errors"
	"fmt"
	"sync"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// chromeRootStorePEM is the roots of the Chrome Root Store snapshot named in
// chrome_root_store_data.go.
//
//go:embed chrome_root_store.pem
var chromeRootStorePEM []byte

// ErrChromeRootStoreReadOnly is returned by add, allowlist, backup, and
// restore on the Chrome Root Store. Chrome ships the store inside the
// browser, so there is no file to change. Local trust decisions live in the
// platform store: use trustprune without --app to work on that.
var ErrChromeRootStoreReadOnly = errors.New("chrome: the Chrome Root Store is built into Chrome and read-only, so add, allowlist, backup, and restore do not apply to it; run trustprune without --app chrome to change the platform store")

var (
	chromeRootsOnce sync.Once
	chromeRoots     []*x509.Certificate
	chromeRootsErr  error
)

// chromeRootCerts parses the embedded snapshot once.
func chromeRootCerts() ([]*x509.Certificate, error) {
	chromeRootsOnce.Do(func() {
		res := certutil.ParsePEMResult(chromeRootStorePEM)
		if res.Skipped != 0 || len(res.Certs) != len(chromeRootStoreSHA256) {
			chromeRootsErr = fmt.Errorf("chrome: embedded Chrome Root Store has %d certificates (%d unreadable), want %d", len(res.Certs), res.Skipped, len(chromeRootStoreSHA256))
			return
		}
		chromeRoots = res.Certs
	})
	return chromeRoots, chromeRootsErr
}

// chromeRootStore lists the roots Chrome trusts for public TLS, from an
// embedded snapshot of the Chrome Root Store. It is used for --app chrome on
// macOS and Windows, where Chrome verifies against its own store and not the
// OS store. It does not include certificates a user or administrator added
// to the OS store, and it does not evaluate the per-root constraints the
// store carries (for example a distrust after a Signed Certificate
// Timestamp date). The snapshot is not read from an installed Chrome.
type chromeRootStore struct{}

var (
	_ Store    = chromeRootStore{}
	_ Lister   = chromeRootStore{}
	_ Modifier = chromeRootStore{}
	_ Saver    = chromeRootStore{}
	_ Informer = chromeRootStore{}
)

// List returns the roots in the snapshot. They are all trusted, so a request
// for only untrusted certificates returns none.
func (chromeRootStore) List(opts *ListOptions) ([]*x509.Certificate, error) {
	if opts != nil && !opts.Trusted {
		return nil, nil
	}
	certs, err := chromeRootCerts()
	if err != nil {
		return nil, err
	}
	return append([]*x509.Certificate(nil), certs...), nil
}

func (chromeRootStore) GetInfo() *Info {
	version := fmt.Sprintf("Root Store v%d", chromeRootStoreVersion)
	if v := chromeVersion(); v != "" {
		version = v + ", " + version
	}
	return &Info{
		Name:    "Chrome",
		Version: version,
		Path:    "built-in snapshot, " + chromeRootStoreSource,
	}
}

func (chromeRootStore) Add([]*x509.Certificate) error { return ErrChromeRootStoreReadOnly }

func (chromeRootStore) Remove(allowlist.Allowlist) error { return ErrChromeRootStoreReadOnly }

func (chromeRootStore) Backup() error { return ErrChromeRootStoreReadOnly }

func (chromeRootStore) Restore(string) error { return ErrChromeRootStoreReadOnly }

func (chromeRootStore) GetLatestBackup() (string, error) {
	return "", fmt.Errorf("%w: %w", ErrChromeRootStoreReadOnly, ErrNoBackupFound)
}
