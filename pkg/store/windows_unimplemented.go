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

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

// ErrWindowsNotImplemented is returned by add, allowlist, backup, and
// restore on the Windows platform store until those operations exist.
// GetLatestBackup also wraps ErrNoBackupFound, because no backup can be
// written until Backup is implemented.
var ErrWindowsNotImplemented = errors.New("add, allowlist, backup, and restore are not implemented on the Windows platform store")

// windowsStore is the Windows platform store. List and GetInfo are in
// windows.go (Windows builds only). Mutating operations and backup lookup
// live here so they can be tested on every OS.
type windowsStore struct{}

var (
	_ Modifier = windowsStore{}
	_ Saver    = windowsStore{}
)

func (windowsStore) Add([]*x509.Certificate) error {
	return ErrWindowsNotImplemented
}

func (windowsStore) Backup() error {
	return ErrWindowsNotImplemented
}

func (windowsStore) Remove(allowlist.Allowlist) error {
	return ErrWindowsNotImplemented
}

func (windowsStore) Restore(string) error {
	return ErrWindowsNotImplemented
}

func (windowsStore) GetLatestBackup() (string, error) {
	return "", fmt.Errorf("%w: %w", ErrWindowsNotImplemented, ErrNoBackupFound)
}
