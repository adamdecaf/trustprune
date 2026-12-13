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
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// captureStderr returns what f prints to stderr.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		out, _ := io.ReadAll(r)
		done <- string(out)
	}()
	f()
	os.Stderr = old
	_ = w.Close()
	return <-done
}

func scanOne(t *testing.T, rawURL string, roots *x509.CertPool, stats *ScanStats) (bool, string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	out := captureStderr(t, func() {
		var authorities CAs
		ok = scanHTTPSHost(&authorities, u, u.Hostname(), roots, stats)
	})
	return ok, out
}

// A server that answers TLS with a certificate from a root outside the
// trust store, like a private enterprise root, is skipped with a skip line
// that names the issuer.
func TestScanHTTPSHost__untrustedIssuer(t *testing.T) {
	old := debug
	debug = false
	t.Cleanup(func() { debug = old })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	stats := &ScanStats{}
	ok, out := scanOne(t, srv.URL, nil, stats)
	if ok {
		t.Fatal("an untrusted chain recorded a CA")
	}
	// The reason depends on the platform verifier: an unknown issuer, or a
	// certificate it rejects another way. It always starts with "certificate".
	if !strings.HasPrefix(out, "skip "+strings.TrimPrefix(srv.URL, "https://")+": certificate ") {
		t.Fatalf("output %q", out)
	}
	if strings.Contains(out, "Unable to get certificates") || strings.Contains(out, "NOTE:") {
		t.Fatalf("output %q", out)
	}
	snap := stats.Snapshot()
	if snap.Failed != 1 || snap.FailedByReason["certificate not trusted"] != 1 {
		t.Fatalf("%+v", snap)
	}
}

func TestScanHTTPSHost__trustedChainStillWorks(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	stats := &ScanStats{}
	ok, out := scanOne(t, srv.URL, pool, stats)
	if !ok || out != "" {
		t.Fatalf("ok=%v out=%q", ok, out)
	}
	if snap := stats.Snapshot(); snap.Failed != 0 || snap.Succeeded != 1 {
		t.Fatalf("%+v", snap)
	}
}

func TestScanHTTPSHost__refused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	stats := &ScanStats{}
	ok, out := scanOne(t, "https://"+addr, nil, stats)
	if ok {
		t.Fatal("refused dial recorded a CA")
	}
	if out != "skip "+addr+": connection refused\n" {
		t.Fatalf("output %q", out)
	}
	if snap := stats.Snapshot(); snap.FailedByReason["unreachable"] != 1 {
		t.Fatalf("%+v", snap)
	}
}

// A name that does not resolve prints one skip line, like every other
// skipped host, and is counted in the stats. DEBUG is not needed.
func TestScanHTTPSHost__doesNotResolve(t *testing.T) {
	old := debug
	debug = false
	t.Cleanup(func() { debug = old })

	// .invalid never resolves (RFC 2606).
	stats := &ScanStats{}
	ok, out := scanOne(t, "https://no-such-host.invalid", nil, stats)
	if ok || out != "skip no-such-host.invalid: name does not resolve\n" {
		t.Fatalf("ok=%v out=%q", ok, out)
	}
	if snap := stats.Snapshot(); snap.FailedByReason["does not resolve"] != 1 || len(snap.FailedHosts) != 1 {
		t.Fatalf("%+v", snap)
	}
}

// Every class of skipped host prints the same "skip <host>: <reason>" shape.
func TestReportSkippedHostOneLineStyle(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail *dialFailure
		want string
	}{
		{"does not resolve", &dialFailure{class: failResolve, detail: "name does not resolve"}, "skip a.example: name does not resolve\n"},
		{"unreachable", &dialFailure{class: failUnreachable, detail: "connection timed out"}, "skip a.example: connection timed out\n"},
		{"not trusted", &dialFailure{class: failUntrusted, detail: "certificate issuer X is not in the trust store"}, "skip a.example: certificate issuer X is not in the trust store\n"},
		{"tls error", &dialFailure{class: failTLS, detail: "EOF"}, "skip a.example: EOF\n"},
		{"no classified reason", nil, "skip a.example: no certificates returned\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := debug
			debug = false
			t.Cleanup(func() { debug = old })
			got := captureStderr(t, func() { reportSkippedHost("a.example", tc.fail) })
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClassifyDialError(t *testing.T) {
	cert := &x509.Certificate{}
	tests := []struct {
		name string
		err  error
		want failClass
	}{
		{"dns", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}}, failResolve},
		{"dns timeout", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}}, failUnreachable},
		{"unknown authority", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{Cert: cert}}, failUntrusted},
		{"hostname", &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: cert, Host: "x"}}, failUntrusted},
		{"expired", &tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Cert: cert, Reason: x509.Expired}}, failUntrusted},
		{"other", io.ErrUnexpectedEOF, failTLS},
	}
	for _, tt := range tests {
		if got := classifyDialError(tt.err); got.class != tt.want || got.detail == "" {
			t.Errorf("%s: got %+v, want class %q", tt.name, got, tt.want)
		}
	}
}

func TestUntrustedDetail__noSANs(t *testing.T) {
	cert := &x509.Certificate{}
	verr := &tls.CertificateVerificationError{
		Err:                    x509.HostnameError{Certificate: cert, Host: "gg.example"},
		UnverifiedCertificates: []*x509.Certificate{cert},
	}
	got := untrustedDetail(verr)
	if !strings.HasPrefix(got, "certificate has no subject alternative names, only a Common Name; issuer ") {
		t.Fatalf("detail %q", got)
	}

	cert.DNSNames = []string{"other.example"}
	if got := untrustedDetail(verr); !strings.HasPrefix(got, "certificate is not valid for this name; issuer ") {
		t.Fatalf("detail %q", got)
	}
}
