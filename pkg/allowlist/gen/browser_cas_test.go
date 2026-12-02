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

package gen

import (
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/store"
)

// notInstalledStore stands in for a browser store that was not found.
type notInstalledStore struct {
	store.Store
}

func (notInstalledStore) List(*store.ListOptions) ([]*x509.Certificate, error) {
	return nil, fmt.Errorf("firefox: %w: no profile", store.ErrStoreNotFound)
}

func TestBrowserCAs__missingStoreIsSilent(t *testing.T) {
	old := debug
	debug = false
	t.Cleanup(func() { debug = old })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	certs, err := browserCAs(func(string) (store.Store, error) {
		return notInstalledStore{}, nil
	})
	os.Stdout, os.Stderr = stdout, stderr
	_ = w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 0 {
		t.Fatalf("got %d certs", len(certs))
	}
	out, _ := io.ReadAll(r)
	if len(out) != 0 {
		t.Fatalf("expected no output for a missing browser store, got %q", out)
	}
}

func TestBrowserCAs__unknownAppIsSkipped(t *testing.T) {
	certs, err := browserCAs(func(name string) (store.Store, error) {
		return nil, fmt.Errorf("unknown app %s", name)
	})
	if err != nil || len(certs) != 0 {
		t.Fatalf("certs=%d err=%v", len(certs), err)
	}
}
