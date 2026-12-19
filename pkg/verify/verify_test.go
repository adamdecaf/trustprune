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

package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func tlsServer(t *testing.T) (*httptest.Server, *x509.CertPool, Host) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	h, err := ParseHost(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return srv, pool, h
}

func TestVerify_TrustedPoolPasses(t *testing.T) {
	_, pool, h := tlsServer(t)
	res := Verify(context.Background(), []Host{h}, Options{Roots: pool})
	if len(res) != 1 || res[0].Status != Passed || res[0].Err != nil {
		t.Fatalf("results %+v", res)
	}
	if HasCertFailures(res) {
		t.Fatal("HasCertFailures on a passing run")
	}
}

func TestVerify_UntrustedPoolIsCertFailure(t *testing.T) {
	_, _, h := tlsServer(t)
	for name, pool := range map[string]*x509.CertPool{"empty": x509.NewCertPool()} {
		res := Verify(context.Background(), []Host{h}, Options{Roots: pool})
		if res[0].Status != CertFailure {
			t.Errorf("%s pool: %v (%v), want CertFailure", name, res[0].Status, res[0].Err)
		}
		if !HasCertFailures(res) || len(CertFailures(res)) != 1 {
			t.Errorf("%s pool: cert failures %v", name, CertFailures(res))
		}
	}
	// A pool that holds a different root does not trust the server.
	other, err := x509.ParseCertificate(otherRootDER(t))
	if err != nil {
		t.Fatal(err)
	}
	unrelated := x509.NewCertPool()
	unrelated.AddCert(other)
	srv, _, h := tlsServer(t)
	_ = srv
	res := Verify(context.Background(), []Host{h}, Options{Roots: unrelated})
	if res[0].Status != CertFailure {
		t.Errorf("unrelated pool: %v (%v), want CertFailure", res[0].Status, res[0].Err)
	}
}

// otherRootDER returns a self-signed CA that signed nothing in these tests.
func otherRootDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerify_WrongHostnameIsCertFailure(t *testing.T) {
	srv, pool, h := tlsServer(t)
	// Dial the server, but present a server name its certificate does not
	// cover. The httptest certificate is valid for example.com and
	// 127.0.0.1 / ::1.
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	wrong := Host{Name: "wrong.example", Port: h.Port}
	res := Verify(context.Background(), []Host{wrong}, Options{Roots: pool, DialContext: dial})
	if res[0].Status != CertFailure {
		t.Fatalf("%v (%v), want CertFailure", res[0].Status, res[0].Err)
	}
	var hostErr x509.HostnameError
	if !errors.As(res[0].Err, &hostErr) {
		t.Fatalf("err %v, want x509.HostnameError", res[0].Err)
	}
}

func TestVerify_ClosedPortIsNetworkFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := ParseHost(ln.Addr().String())
	_ = ln.Close()
	res := Verify(context.Background(), []Host{h}, Options{Roots: x509.NewCertPool()})
	if res[0].Status != NetworkFailure {
		t.Fatalf("%v (%v), want NetworkFailure", res[0].Status, res[0].Err)
	}
	if HasCertFailures(res) || len(NetworkFailures(res)) != 1 {
		t.Fatal("closed port counted as a certificate failure")
	}
}

func TestVerify_UnreachableAndCanceledAreNetworkFailures(t *testing.T) {
	h := Host{Name: "unreachable.example", Port: "443"}
	unreachable := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: h.Name, IsNotFound: true}
	}
	res := Verify(context.Background(), []Host{h}, Options{DialContext: unreachable})
	if res[0].Status != NetworkFailure {
		t.Fatalf("unreachable: %v, want NetworkFailure", res[0].Status)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, pool, srvHost := tlsServer(t)
	res = Verify(ctx, []Host{srvHost}, Options{Roots: pool})
	if res[0].Status != NetworkFailure {
		t.Fatalf("canceled: %v (%v), want NetworkFailure", res[0].Status, res[0].Err)
	}
}

func TestVerify_TimeoutIsNetworkFailure(t *testing.T) {
	// A listener that accepts but never speaks TLS.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	h, _ := ParseHost(ln.Addr().String())
	start := time.Now()
	res := Verify(context.Background(), []Host{h}, Options{Timeout: 200 * time.Millisecond})
	if res[0].Status != NetworkFailure {
		t.Fatalf("%v (%v), want NetworkFailure", res[0].Status, res[0].Err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not applied")
	}
}

func TestVerify_NonTLSServerIsNetworkFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()
	h, _ := ParseHost(ln.Addr().String())
	res := Verify(context.Background(), []Host{h}, Options{Timeout: 5 * time.Second})
	if res[0].Status != NetworkFailure {
		t.Fatalf("%v (%v), want NetworkFailure", res[0].Status, res[0].Err)
	}
}

func TestClassifyError(t *testing.T) {
	if ClassifyError(nil) != Passed {
		t.Error("nil")
	}
	cases := []struct {
		err  error
		want Status
	}{
		{x509.UnknownAuthorityError{}, CertFailure},
		{x509.CertificateInvalidError{Reason: x509.Expired}, CertFailure},
		{x509.HostnameError{Host: "x"}, CertFailure},
		{x509.SystemRootsError{}, CertFailure},
		{&tls.CertificateVerificationError{Err: errors.New("wrapped")}, CertFailure},
		{errors.New("tls: handshake failure"), NetworkFailure},
		{context.DeadlineExceeded, NetworkFailure},
	}
	for _, tc := range cases {
		if got := ClassifyError(tc.err); got != tc.want {
			t.Errorf("ClassifyError(%T) = %v, want %v", tc.err, got, tc.want)
		}
	}
	for _, s := range []Status{Passed, CertFailure, NetworkFailure, Status(9)} {
		if s.String() == "" {
			t.Errorf("status %d has no name", s)
		}
	}
}

func TestVerify_MixedResultsKeepOrder(t *testing.T) {
	_, pool, good := tlsServer(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed, _ := ParseHost(ln.Addr().String())
	_ = ln.Close()
	res := Verify(context.Background(), []Host{good, closed}, Options{Roots: pool})
	if len(res) != 2 || res[0].Status != Passed || res[1].Status != NetworkFailure {
		t.Fatalf("%+v", res)
	}
	res = Verify(context.Background(), []Host{good}, Options{Roots: x509.NewCertPool()})
	if res[0].Status != CertFailure || len(CertFailures(res)) != 1 || CertFailures(res)[0] != good {
		t.Fatalf("%+v", res)
	}
}

// blockCloseNotifyConn passes the two client handshake writes through,
// then blocks later writes (close_notify) until the connection is closed.
// Deadlines are ignored, as when a peer stops reading.
type blockCloseNotifyConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	writes int
}

func (c *blockCloseNotifyConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	n := c.writes
	c.mu.Unlock()
	if n > clientHandshakeWrites {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *blockCloseNotifyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// clientHandshakeWrites is how many writes a TLS 1.2/1.3 client makes
// during the handshake with the test server: ClientHello, then the
// ChangeCipherSpec and Finished records (TLS 1.2).
const clientHandshakeWrites = 2

func TestVerify_CloseDoesNotWaitForCloseNotify(t *testing.T) {
	srv, pool, _ := tlsServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		sc := tls.Server(c, &tls.Config{Certificates: srv.TLS.Certificates})
		_ = sc.Handshake()
		// Hold the connection open without reading.
		<-done
	}()
	var client *blockCloseNotifyConn
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		if err != nil {
			return nil, err
		}
		client = &blockCloseNotifyConn{Conn: raw, closed: make(chan struct{})}
		return client, nil
	}
	h, err := ParseHost(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	doneVerify := make(chan []Result, 1)
	go func() {
		doneVerify <- Verify(context.Background(), []Host{h}, Options{Roots: pool, DialContext: dial, Timeout: 20 * time.Second})
	}()
	var res []Result
	select {
	case res = <-doneVerify:
	case <-time.After(3 * time.Second):
		t.Fatal("Verify did not return within 3s; cleanup waited on close_notify")
	}
	if res[0].Status != Passed {
		t.Fatalf("%v (%v), want Passed", res[0].Status, res[0].Err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("Verify took %v; cleanup waited on close_notify", el)
	}
	client.mu.Lock()
	writes := client.writes
	client.mu.Unlock()
	if writes != clientHandshakeWrites {
		t.Fatalf("client wrote %d times, want %d handshake writes and no close_notify", writes, clientHandshakeWrites)
	}
}
