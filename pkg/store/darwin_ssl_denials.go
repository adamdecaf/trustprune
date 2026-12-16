//go:build darwin
// +build darwin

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
// that cannot be exported or parsed counts as having no denials, so its
// roots are planned for distrust rather than skipped.
func readDarwinSSLDenials() darwinSSLDenials {
	return darwinSSLDenials{
		admin:  exportDarwinTrustDomain("-d"),
		system: exportDarwinTrustDomain("-s"),
	}
}

func exportDarwinTrustDomain(flag string) map[string]bool {
	dir, err := os.MkdirTemp("", "trustprune-trust-settings")
	if err != nil {
		return nil
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "settings.plist")
	if err := exec.Command("/usr/bin/security", "trust-settings-export", flag, path).Run(); err != nil {
		return nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // a temp file this process just wrote
	if err != nil {
		return nil
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		xmlPath := filepath.Join(dir, "settings.xml")
		if err := exec.Command("/usr/bin/plutil", "-convert", "xml1", "-o", xmlPath, path).Run(); err != nil {
			return nil
		}
		if data, err = os.ReadFile(xmlPath); err != nil { //nolint:gosec // a temp file plutil just wrote
			return nil
		}
	}
	denied, err := parseDarwinTrustSettingsPlist(data)
	if err != nil {
		return nil
	}
	return denied
}

// SecTrustSettingsResult values.
const darwinTrustResultDeny = 3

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

func darwinSettingsDenySSL(settings []any) bool {
	for _, s := range settings {
		dict, ok := s.(map[string]any)
		if !ok {
			continue
		}
		result, ok := plistInt(dict["kSecTrustSettingsResult"])
		if !ok || result != darwinTrustResultDeny {
			continue
		}
		if policy, present := dict["kSecTrustSettingsPolicy"]; present && !darwinPolicyIsSSL(policy) {
			continue
		}
		constrained := false
		for _, k := range []string{"kSecTrustSettingsApplication", "kSecTrustSettingsPolicyString", "kSecTrustSettingsAllowedError"} {
			if _, present := dict[k]; present {
				constrained = true
			}
		}
		if ku, present := dict["kSecTrustSettingsKeyUsage"]; present {
			if n, ok := plistInt(ku); !ok || n != -1 && n != 0xffffffff {
				constrained = true
			}
		}
		if !constrained {
			return true
		}
	}
	return false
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
