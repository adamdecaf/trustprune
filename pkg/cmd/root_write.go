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

package cmd

import (
	"io"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/store"
)

// AllowlistInRoot applies the allowlist at path to app's store (or the Linux
// platform store when app is empty) inside an offline root filesystem.
func AllowlistInRoot(app, root, path string, opts allowlist.FetchOptions, stdout io.Writer) error {
	s, err := store.ForAppInRoot(app, root)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return allowlistStore(s, app, path, opts, stdout)
}

// AddCertsInRoot adds the certificates in file to app's store (or the Linux
// platform store when app is empty) inside an offline root filesystem.
func AddCertsInRoot(app, root, file string) error {
	s, err := store.ForAppInRoot(app, root)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return addCerts(s, file)
}

// RestoreInRoot restores app's store (or the Linux platform store when app
// is empty) inside an offline root filesystem from backup, or from the
// newest offline backup of that root when backup is empty.
func RestoreInRoot(app, root, backup string) error {
	s, err := store.ForAppInRoot(app, root)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return restoreStore(s, backup)
}

// CreateInRoot reads app's store (or the Linux platform store when app is
// empty) inside an offline root filesystem and writes the trusted
// certificates that match the allowlist. The store is not modified.
func CreateInRoot(app, root string, opts CreateOptions) error {
	s, err := store.ForAppInRoot(app, root)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(s) }()
	return CreateFromStore(s, opts)
}
