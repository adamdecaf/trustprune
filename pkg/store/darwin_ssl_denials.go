//go:build darwin
// +build darwin

// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package store

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"crypto/x509"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// darwinSSLDenials records, by uppercase SHA-1 of the certificate, which
// certificates have an unrestricted SSL deny in the admin and system trust
// settings domains. allowlist writes its deny into the admin domain
// (`security add-trusted-cert -d -r deny -p ssl`), so only those domains
// show the state it sets. A per-user deny, a deny for another policy (such
// as S/MIME), or a deny limited by a host name, application, or key usage
// does not count.
type darwinSSLDenials struct {
	admin  map[string]bool
	system map[string]bool
}

// sslDenied reports whether c already has a device-wide unrestricted SSL
// deny. Admin settings override system settings for the same certificate.
func (d darwinSSLDenials) sslDenied(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	key := strings.ToUpper(certutil.GetHexSHA1Fingerprint(*c))
	if denied, ok := d.admin[key]; ok {
		return denied
	}
	return d.system[key]
}

// readDarwinSSLDenials exports the admin and system trust settings. A domain
// with no trust settings at all is empty. Any other export, conversion,
// read, or parse failure is an error: the caller must not plan from
// incomplete settings, because an unread admin setting could override a
// system deny.
func readDarwinSSLDenials() (darwinSSLDenials, error) {
	admin, err := exportDarwinTrustDomain("admin", "-d")
	if err != nil {
		return darwinSSLDenials{}, err
	}
	system, err := exportDarwinTrustDomain("system", "-s")
	if err != nil {
		return darwinSSLDenials{}, err
	}
	return darwinSSLDenials{admin: admin, system: system}, nil
}

// darwinNoTrustSettings is the message security prints when a trust
// settings domain has no settings file.
const darwinNoTrustSettings = "No Trust Settings were found"

func exportDarwinTrustDomain(domain, flag string) (map[string]bool, error) {
	fail := func(err error) (map[string]bool, error) {
		return nil, fmt.Errorf("can't read the macOS %s trust settings: %w", domain, err)
	}
	dir, err := os.MkdirTemp("", "trustprune-trust-settings")
	if err != nil {
		return fail(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "settings.plist")
	if out, err := exec.Command("/usr/bin/security", "trust-settings-export", flag, path).CombinedOutput(); err != nil {
		if strings.Contains(string(out), darwinNoTrustSettings) {
			return map[string]bool{}, nil
		}
		return fail(fmt.Errorf("security trust-settings-export %s: %w: %s", flag, err, strings.TrimSpace(string(out))))
	}
	data, err := os.ReadFile(path) //nolint:gosec // a temp file this process just wrote
	if err != nil {
		return fail(err)
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		xmlPath := filepath.Join(dir, "settings.xml")
		if out, err := exec.Command("/usr/bin/plutil", "-convert", "xml1", "-o", xmlPath, path).CombinedOutput(); err != nil {
			return fail(fmt.Errorf("plutil -convert xml1: %w: %s", err, strings.TrimSpace(string(out))))
		}
		if data, err = os.ReadFile(xmlPath); err != nil { //nolint:gosec // a temp file plutil just wrote
			return fail(err)
		}
	}
	denied, err := parseDarwinTrustSettingsPlist(data)
	if err != nil {
		return fail(err)
	}
	return denied, nil
}

// SecTrustSettingsResult values.
const (
	darwinTrustResultTrustRoot   = 1
	darwinTrustResultDeny        = 3
	darwinTrustResultUnspecified = 4
)

// appleSSLPolicyOID is the body of CSSMOID_APPLE_TP_SSL
// (1.2.840.113635.100.1.3), as stored in kSecTrustSettingsPolicy.
var appleSSLPolicyOID = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x01, 0x03}

// parseDarwinTrustSettingsPlist reads an exported trust settings plist and
// returns, for each certificate listed (keyed by its SHA-1), whether it has
// an unrestricted deny that applies to SSL.
func parseDarwinTrustSettingsPlist(data []byte) (map[string]bool, error) {
	root, err := parseXMLPlistDict(data)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool)
	list, _ := root["trustList"].(map[string]any)
	for key, v := range list {
		entry, ok := v.(map[string]any)
		if !ok {
			continue
		}
		settings, _ := entry["trustSettings"].([]any)
		out[strings.ToUpper(key)] = darwinSettingsDenySSL(settings)
	}
	return out, nil
}

// darwinSettingsDenySSL reports whether the ordered trust settings of one
// certificate deny it for SSL server authentication. macOS uses the first
// entry whose constraints match the evaluation, so the entries are read in
// order and the first one that applies to SSL server decides: the
// certificate is denied only when that entry's result is Deny and the entry
// has no constraint that limits where it applies.
func darwinSettingsDenySSL(settings []any) bool {
	for _, s := range settings {
		dict, ok := s.(map[string]any)
		if !ok {
			continue
		}
		// A missing result defaults to TrustRoot.
		result := int64(darwinTrustResultTrustRoot)
		if n, ok := plistInt(dict["kSecTrustSettingsResult"]); ok {
			result = n
		}
		if !darwinSettingAppliesToSSLServer(dict) {
			continue
		}
		if result == darwinTrustResultUnspecified {
			// The first matching entry decides, even when it is
			// Unspecified: that result neither trusts nor distrusts, so
			// later entries, including a Deny, are not used.
			return false
		}
		if result != darwinTrustResultDeny {
			return false
		}
		for _, k := range []string{"kSecTrustSettingsApplication", "kSecTrustSettingsPolicyString", "kSecTrustSettingsAllowedError", "kSecTrustSettingsPolicyOptions"} {
			if _, present := dict[k]; present {
				return false
			}
		}
		if ku, present := dict["kSecTrustSettingsKeyUsage"]; present {
			if n, ok := plistInt(ku); !ok || (n != -1 && n != 0xffffffff) {
				return false
			}
		}
		return true
	}
	return false
}

// darwinSettingAppliesToSSLServer reports whether a trust setting's policy
// covers SSL server authentication. No policy means every policy. The SSL
// policy OID is shared by sslServer and sslClient, so a setting named
// sslClient does not count; an absent name or sslServer does.
func darwinSettingAppliesToSSLServer(dict map[string]any) bool {
	if policy, present := dict["kSecTrustSettingsPolicy"]; present && !darwinPolicyIsSSL(policy) {
		return false
	}
	if name, present := dict["kSecTrustSettingsPolicyName"]; present {
		s, ok := name.(string)
		if !ok || s != "sslServer" {
			return false
		}
	}
	return true
}

func darwinPolicyIsSSL(policy any) bool {
	switch p := policy.(type) {
	case []byte:
		return bytes.Equal(p, appleSSLPolicyOID)
	case string:
		return p == "1.2.840.113635.100.1.3" || strings.EqualFold(p, "SSL")
	}
	return false
}

func plistInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case string:
		i, err := strconv.ParseInt(n, 10, 64)
		return i, err == nil
	}
	return 0, false
}

// parseXMLPlistDict parses an XML property list whose root is a dict.
// Values are map[string]any, []any, string, []byte, int64, bool, or a date
// string.
func parseXMLPlistDict(body []byte) (map[string]any, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("reading plist: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "plist" {
				return nil, fmt.Errorf("expected plist root, got <%s>", se.Name.Local)
			}
			break
		}
	}
	v, err := nextPlistValue(dec)
	if err != nil {
		return nil, err
	}
	d, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("plist root is not a dict")
	}
	return d, nil
}

func nextPlistValue(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return readPlistElement(dec, t)
		case xml.EndElement:
			return nil, fmt.Errorf("unexpected end of <%s>", t.Name.Local)
		}
	}
}

func readPlistElement(dec *xml.Decoder, se xml.StartElement) (any, error) {
	switch se.Name.Local {
	case "dict":
		d := map[string]any{}
		var key *string
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if key == nil {
					if t.Name.Local != "key" {
						return nil, fmt.Errorf("expected <key> in dict, got <%s>", t.Name.Local)
					}
					k, err := plistText(dec, "key")
					if err != nil {
						return nil, err
					}
					key = &k
					continue
				}
				v, err := readPlistElement(dec, t)
				if err != nil {
					return nil, err
				}
				d[*key] = v
				key = nil
			case xml.EndElement:
				if t.Name.Local == "dict" {
					return d, nil
				}
			}
		}
	case "array":
		arr := []any{}
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				v, err := readPlistElement(dec, t)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			case xml.EndElement:
				if t.Name.Local == "array" {
					return arr, nil
				}
			}
		}
	case "string", "date":
		return plistText(dec, se.Name.Local)
	case "integer":
		s, err := plistText(dec, "integer")
		if err != nil {
			return nil, err
		}
		return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	case "real":
		return plistText(dec, "real")
	case "data":
		s, err := plistText(dec, "data")
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	case "true":
		return true, dec.Skip()
	case "false":
		return false, dec.Skip()
	}
	return nil, fmt.Errorf("unsupported plist element <%s>", se.Name.Local)
}

func plistText(dec *xml.Decoder, name string) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("unexpected end of <%s>", name)
			}
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local == name {
				return b.String(), nil
			}
		}
	}
}
