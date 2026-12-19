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

// Package verify checks TLS connections to a list of hosts against a set of
// roots. It is the core of the post-change smoke test: after allowlist writes
// a store, each host is dialed with the new roots, and results are split into
// certificate failures (which call for a rollback) and network failures
// (which do not).
package verify

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// DefaultPort is used when a host has no port.
const DefaultPort = "443"

// Host is one host to verify, normalized to host and port.
type Host struct {
	// Name is the host without brackets or port. It is the TLS server name.
	Name string
	// Port is the TCP port, DefaultPort when none was given.
	Port string
}

// Addr is the host:port to dial.
func (h Host) Addr() string { return net.JoinHostPort(h.Name, h.Port) }

// String is Addr.
func (h Host) String() string { return h.Addr() }

// ParseHosts parses a comma-separated list of hosts, as passed to
// --verify-hosts. Blank items are ignored. Hosts are deduplicated, keeping
// first-seen order. An empty list is an error.
func ParseHosts(value string) ([]Host, error) {
	var toks []string
	for _, p := range strings.Split(value, ",") {
		if p = strings.TrimSpace(p); p != "" {
			toks = append(toks, p)
		}
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("no hosts given")
	}
	return parseTokens(toks)
}

// LoadHostsFile reads hosts from path, one per line. Blank lines and lines
// whose first non-space character is '#' are skipped, and each line is
// trimmed. A line may hold one host; commas are not split, so a stray comma
// is an invalid host. Hosts are deduplicated, keeping first-seen order. A
// file with no hosts is an error.
func LoadHostsFile(path string) ([]Host, error) {
	f, err := os.Open(path) //nolint:gosec // a user-supplied host list
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	hosts, err := ParseHostsFile(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return hosts, nil
}

// ParseHostsFile reads hosts from r the way LoadHostsFile does.
func ParseHostsFile(r io.Reader) ([]Host, error) {
	var toks []string
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.Contains(s, ",") {
			return nil, fmt.Errorf("line %d: %q: one host per line", line, s)
		}
		toks = append(toks, s)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("no hosts found")
	}
	return parseTokens(toks)
}

func parseTokens(toks []string) ([]Host, error) {
	seen := make(map[string]struct{}, len(toks))
	out := make([]Host, 0, len(toks))
	for _, tok := range toks {
		h, err := ParseHost(tok)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(h.Name) + ":" + h.Port
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

// ParseHost normalizes one host entry: "host", "host:port", an IPv6 literal
// ("::1" or "[::1]"), "[ipv6]:port", or an https URL with only a host and an
// optional trailing slash. The default port is 443. Host names are
// lower-cased and a trailing dot is dropped.
func ParseHost(tok string) (Host, error) {
	orig := tok
	tok = strings.TrimSpace(tok)
	bad := func(why string) (Host, error) {
		return Host{}, fmt.Errorf("invalid host %q: %s", orig, why)
	}
	if tok == "" {
		return bad("empty host")
	}
	if strings.Contains(tok, "://") {
		u, err := url.Parse(tok)
		if err != nil {
			return bad("invalid URL")
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return bad("unsupported URL scheme (https required)")
		}
		if u.User != nil {
			return bad("userinfo not allowed")
		}
		// ForceQuery catches a bare "?", and the original text is checked
		// for "#" because an empty fragment is not recorded.
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(tok, "#") {
			return bad("URL path, query, or fragment not allowed")
		}
		if u.Host == "" {
			return bad("missing host")
		}
		tok = u.Host
	} else if strings.ContainsAny(tok, "/?#@") {
		return bad("not a host")
	}

	host, port := tok, ""
	switch {
	case strings.HasPrefix(tok, "["):
		end := strings.IndexByte(tok, ']')
		if end < 0 {
			return bad("missing ']'")
		}
		host = tok[1:end]
		rest := tok[end+1:]
		switch {
		case rest == "":
		case strings.HasPrefix(rest, ":"):
			port = rest[1:]
			if port == "" {
				return bad("invalid port")
			}
		default:
			return bad("unexpected text after ']'")
		}
		if net.ParseIP(host) == nil {
			return bad("bracketed host is not an IP address")
		}
	case strings.Count(tok, ":") == 1:
		h, p, err := net.SplitHostPort(tok)
		if err != nil {
			return bad("invalid host:port")
		}
		if p == "" {
			return bad("invalid port")
		}
		host, port = h, p
	case strings.Count(tok, ":") > 1:
		if net.ParseIP(tok) == nil {
			return bad("IPv6 address must be bracketed when it has a port")
		}
	}
	if port == "" {
		port = DefaultPort
	} else {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return bad("invalid port")
		}
		port = strconv.Itoa(n)
	}
	if host == "" {
		return bad("empty host")
	}
	if ip := net.ParseIP(host); ip == nil {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if err := validDNSName(host); err != nil {
			return bad(err.Error())
		}
	}
	return Host{Name: host, Port: port}, nil
}

func validDNSName(s string) error {
	if s == "" || len(s) > 253 {
		return fmt.Errorf("invalid hostname")
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid hostname")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return fmt.Errorf("invalid hostname")
			}
		}
	}
	return nil
}
