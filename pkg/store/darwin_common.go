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
	"fmt"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// These helpers are shared by the macOS store and kept free of build tags so
// they are tested on every platform.

// dedupeCertsByFingerprint drops nil certificates and repeats of a SHA-256
// fingerprint, keeping the first of each.
func dedupeCertsByFingerprint(certs []*x509.Certificate) []*x509.Certificate {
	seen := make(map[string]struct{}, len(certs))
	var res []*x509.Certificate
	for _, c := range certs {
		if c == nil {
			continue
		}
		fp := certutil.GetHexSHA256Fingerprint(*c)
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		res = append(res, c)
	}
	return res
}

// dumpTrustSettingsErr classifies the result of `security dump-trust-settings`
// for one domain. The tool exits non-zero with "No Trust Settings were found"
// when a domain has none, which is an empty result, not a failure. Any other
// failure means the trust settings are unknown, so a content hash built from
// them would be wrong.
func dumpTrustSettingsErr(domain string, out []byte, err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(strings.ToLower(string(out)), "no trust settings were found") {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	if msg == "" {
		return fmt.Errorf("security dump-trust-settings (%s domain): %w", domain, err)
	}
	return fmt.Errorf("security dump-trust-settings (%s domain): %w: %s", domain, err, msg)
}

// darwinEntryState is the hash state for a certificate in keychain with trust
// (denied, trusted, or default). Spaces in a keychain path are escaped so the
// "<fingerprint> <state>" hash line stays unambiguous.
func darwinEntryState(keychain, trust string) string {
	return "keychain=" + strings.ReplaceAll(keychain, " ", "%20") + ";" + trust
}
