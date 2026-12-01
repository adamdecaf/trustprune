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

package allowlist

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestShippedAllowlistsExcludeBlocklisted(t *testing.T) {
	t.Parallel()

	certs, err := certutil.ParseTrustedServerCerts(bytes.NewReader(readGzip(t, "../../testdata/certdata.txt.gz")))
	if err != nil {
		t.Fatal(err)
	}
	byFP := make(map[string]*certutil.TrustedServerCert, len(certs))
	for i := range certs {
		if certs[i].Cert == nil {
			continue
		}
		fp := certutil.GetHexSHA256Fingerprint(*certs[i].Cert)
		byFP[fp] = &certs[i]
	}

	paths, err := filepath.Glob("../../docs/downloads/allowlists/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no shipped allowlists found")
	}
	for _, path := range paths {
		path := path
		t.Run(filepath.Base(path), func(t *testing.T) {
			t.Parallel()
			al, err := FromFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(al.Fingerprints) == 0 {
				t.Fatal("allowlist has no fingerprints")
			}
			for _, fp := range al.Fingerprints {
				info, ok := byFP[fp]
				if !ok || info.Cert == nil {
					t.Errorf("fingerprint %s is not in the certdata fixture", fp)
					continue
				}
				if OmitFromShippedAllowlist(info.Cert) {
					t.Errorf("%s %s is removed by a built-in denylist or blocklist %v",
						info.Cert.Subject.CommonName, fp, BlocklistIDs(info.Cert))
				}
			}
		})
	}
}
