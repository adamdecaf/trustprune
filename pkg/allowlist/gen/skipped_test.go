// Copyright 2018 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gen

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSkippedHostsSummary(t *testing.T) {
	var none *SkippedHosts
	if none.Total() != 0 || none.Summary() != "" || none.String() != "" {
		t.Fatal("a nil SkippedHosts should count nothing")
	}
	none.note(failTLS) // must not panic

	s := &SkippedHosts{}
	if s.String() != "" {
		t.Fatalf("empty = %q", s.String())
	}
	s.note(failTLS)
	if got := s.String(); got != "skipped 1 host: tls error 1" {
		t.Fatalf("one host = %q", got)
	}
	s.note(failUntrusted)
	s.note(failResolve)
	s.note(failResolve)
	s.note(failUnreachable)
	const want = "skipped 5 hosts: does not resolve 2, unreachable 1, certificate not trusted 1, tls error 1"
	if got := s.String(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// FindCAsWithSkips prints one skip line per skipped host and counts them by
// reason without --stats. A skipped host adds no root.
func TestFindCAsWithSkipsCountsReasons(t *testing.T) {
	old := debug
	debug = false
	t.Cleanup(func() { debug = old })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	untrusted, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedAddr := ln.Addr().String()
	_ = ln.Close()
	refused, err := url.Parse("https://" + refusedAddr)
	if err != nil {
		t.Fatal(err)
	}

	var cas []*CA
	var skips *SkippedHosts
	out := captureStderr(t, func() {
		cas, skips, err = FindCAsWithSkips([]*url.URL{untrusted, refused}, nil, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cas) != 0 {
		t.Fatalf("skipped hosts added %d roots", len(cas))
	}
	if got := skips.String(); got != "skipped 2 hosts: unreachable 1, certificate not trusted 1" {
		t.Fatalf("summary %q", got)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want one line per skipped host, got %q", out)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "skip 127.0.0.1:") {
			t.Errorf("line %q is not a skip line", line)
		}
	}
}

// Two refused ports on one host print two different lines, so each skipped
// endpoint can be told apart.
func TestFindCAsWithSkipsKeepsPorts(t *testing.T) {
	var urls []*url.URL
	var addrs []string
	for i := 0; i < 2; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		u, err := url.Parse("https://" + addr)
		if err != nil {
			t.Fatal(err)
		}
		urls = append(urls, u)
		addrs = append(addrs, addr)
	}
	var skips *SkippedHosts
	var err error
	out := captureStderr(t, func() {
		_, skips, err = FindCAsWithSkips(urls, nil, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		if want := "skip " + addr + ": connection refused\n"; !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if got := skips.String(); got != "skipped 2 hosts: unreachable 2" {
		t.Fatalf("summary %q", got)
	}
}

// A server that answers TLS but whose chain does not end in a root of the
// scan's trust store is skipped with a skip line and counted, and adds no root.
func TestScanHTTPSHostSkipsUnverifiedChain(t *testing.T) {
	oldDebug, oldSkip := debug, skipVerify
	debug, skipVerify = false, true
	t.Cleanup(func() { debug, skipVerify = oldDebug, oldSkip })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	var authorities CAs
	skips := &SkippedHosts{}
	var ok bool
	out := captureStderr(t, func() {
		ok = scanHTTPSHostSkips(&authorities, u, u.Hostname(), nil, nil, skips)
	})
	if ok || len(authorities.items) != 0 {
		t.Fatalf("an unverified chain recorded a CA: ok=%v roots=%d", ok, len(authorities.items))
	}
	if want := "skip " + u.Host + ": certificate chain does not verify: "; !strings.HasPrefix(out, want) {
		t.Fatalf("output %q, want prefix %q", out, want)
	}
	if strings.Contains(out, "WARNING") {
		t.Fatalf("output %q", out)
	}
	if got := skips.String(); got != "skipped 1 host: certificate not trusted 1" {
		t.Fatalf("summary %q", got)
	}
}
