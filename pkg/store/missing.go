// Copyright 2018 Adam Shannon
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

// ErrStoreNotFound is wrapped by every error a missing application store
// returns. Callers that treat a browser that is not installed as "skip"
// match it with errors.Is.
var ErrStoreNotFound = errors.New("store not found")

// missingStore is returned for an application whose trust store was not
// found on this machine, such as a browser that is not installed. Every
// operation returns an error wrapping ErrStoreNotFound that names the app
// and what was looked for. Nothing is printed and nothing is written, so
// callers that sweep many apps can skip it and commands that target the app
// exit with the error. Dry-run changes nothing: the error is the same.
type missingStore struct {
	// app is the --app name, e.g. "firefox"
	app string

	// name is the display name used in Info, e.g. "Firefox"
	name string

	// looked describes what was searched for, e.g. "a Firefox profile with a cert9.db or cert8.db"
	looked string
}

var (
	_ Store    = missingStore{}
	_ Lister   = missingStore{}
	_ Modifier = missingStore{}
	_ Saver    = missingStore{}
	_ Informer = missingStore{}
)

func newMissingStore(app, name, looked string) missingStore {
	return missingStore{app: app, name: name, looked: looked}
}

func (s missingStore) err() error {
	return fmt.Errorf("%s: %w: no %s", s.app, ErrStoreNotFound, s.looked)
}

func (s missingStore) Add([]*x509.Certificate) error { return s.err() }

func (s missingStore) Remove(allowlist.Allowlist) error { return s.err() }

func (s missingStore) List(*ListOptions) ([]*x509.Certificate, error) { return nil, s.err() }

func (s missingStore) Backup() error { return s.err() }

func (s missingStore) GetLatestBackup() (string, error) { return "", s.err() }

func (s missingStore) Restore(string) error { return s.err() }

func (s missingStore) GetInfo() *Info {
	return &Info{Name: s.name}
}
