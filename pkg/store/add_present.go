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
	"fmt"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// partitionNewCerts splits certs into those whose SHA-256 is not yet in
// existing (or earlier in certs) and those already present.
func partitionNewCerts(existing, certs []*x509.Certificate) (add, present []*x509.Certificate) {
	seen := make(map[string]struct{}, len(existing)+len(certs))
	for _, c := range existing {
		if c == nil {
			continue
		}
		seen[certutil.GetHexSHA256Fingerprint(*c)] = struct{}{}
	}
	for _, c := range certs {
		if c == nil {
			continue
		}
		fp := certutil.GetHexSHA256Fingerprint(*c)
		if _, ok := seen[fp]; ok {
			present = append(present, c)
			continue
		}
		seen[fp] = struct{}{}
		add = append(add, c)
	}
	return add, present
}

// reportDryRunAdd prints a dry-run add plan. Certificates already in the
// store are listed as "already present". When none would be added, the
// header says "already present" instead of "would add".
func reportDryRunAdd(storeName, path string, add, present []*x509.Certificate, extras ...string) {
	details := reportDryRunCerts("add", add)
	details = append(details, reportDryRunCerts("already present", present)...)
	details = append(details, extras...)
	if len(add) == 0 {
		w := dryRunWriter()
		if path != "" {
			fmt.Fprintf(w, "dry-run: already present in %s at %s\n", storeName, path)
		} else {
			fmt.Fprintf(w, "dry-run: already present in %s\n", storeName)
		}
		for _, d := range details {
			fmt.Fprintf(w, "  %s\n", d)
		}
		return
	}
	reportDryRun("add certificates to", storeName, path, details...)
}

// reportAlreadyPresent prints live-add lines for certificates that were
// skipped because their SHA-256 was already in the store.
func reportAlreadyPresent(certs []*x509.Certificate) {
	if len(certs) == 0 {
		return
	}
	w := dryRunWriter()
	for i := range certs {
		fmt.Fprintf(w, "already present %s\n", formatCertLine(certs[i]))
	}
}
