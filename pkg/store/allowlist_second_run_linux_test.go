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

//go:build linux
// +build linux

package store

import (
	"crypto/x509"
	"path/filepath"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestAllowlistSecondRunPlansNothing_Linux(t *testing.T) {
	keep := loadStoreCert(t, "example.crt", 0)
	drop := loadStoreCert(t, "localcert.pem", 0)
	al := allowlist.FromCertificates([]*x509.Certificate{keep})

	t.Run("directory", func(t *testing.T) {
		s := linuxTestStore(t)
		if err := certutil.ToFile(filepath.Join(s.ca.dir, "local.crt"), []*x509.Certificate{drop}); err != nil {
			t.Fatal(err)
		}
		assertSecondRunPlansNothing(t, s, al, 1, nil)
	})

	t.Run("blocklist", func(t *testing.T) {
		s := linuxBlocklistTestStore(t)
		// The distrust file lands in blocklist/. The refresh command is a
		// no-op here, so stand in for p11-kit and regenerate the bundle
		// without the blocklisted certificate.
		assertSecondRunPlansNothing(t, s, al, 1, func() {
			if err := certutil.ToFile(s.ca.all, []*x509.Certificate{keep}); err != nil {
				t.Fatal(err)
			}
		})
	})
}
