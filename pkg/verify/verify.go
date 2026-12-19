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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// DefaultTimeout is the per-host timeout, the same 30 seconds connect uses
// for its dial and handshake.
const DefaultTimeout = 30 * time.Second

// Status is the outcome of verifying one host.
type Status int

const (
	// Passed means the handshake completed and the chain verified.
	Passed Status = iota
	// CertFailure means certificate verification failed: an unknown
	// authority, an invalid certificate, a host name mismatch, or
	// unavailable system roots. These are the failures a rollback answers.
	CertFailure
	// NetworkFailure means the host could not be checked for a reason
	// other than its certificate: DNS, a refused or failed connection, a
	// timeout, a canceled context, or a non-certificate handshake error.
	// These do not call for a rollback.
	NetworkFailure
)

func (s Status) String() string {
	switch s {
	case Passed:
		return "passed"
	case CertFailure:
		return "certificate failure"
	case NetworkFailure:
		return "network failure"
	}
	return "unknown"
}

// Result is the outcome for one host.
type Result struct {
	Host   Host
	Status Status
	// Err is nil when Status is Passed.
	Err error
}

// Options configure Verify.
type Options struct {
	// Roots verifies server chains. Nil uses the system roots.
	Roots *x509.CertPool
	// Timeout bounds each host's dial and handshake. Zero means
	// DefaultTimeout.
	Timeout time.Duration
	// DialContext dials the TCP connection. Nil uses a net.Dialer.
	// Tests can point it at a local server.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Verify checks each host in order and returns one Result per host. The
// caller's context bounds the whole run; each host also gets its own
// timeout.
func Verify(ctx context.Context, hosts []Host, opts Options) []Result {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dial := opts.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	out := make([]Result, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, verifyOne(ctx, h, opts.Roots, timeout, dial))
	}
	return out
}

func verifyOne(ctx context.Context, h Host, roots *x509.CertPool, timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) Result {
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := dial(hctx, "tcp", h.Addr())
	if err != nil {
		return Result{Host: h, Status: NetworkFailure, Err: err}
	}
	conn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: h.Name,
		RootCAs:    roots,
	})
	err = conn.HandshakeContext(hctx)
	// Close the TCP connection directly. tls.Conn.Close sends close_notify
	// and can wait up to five seconds for the peer, ignoring hctx.
	_ = raw.Close()
	if err == nil {
		return Result{Host: h, Status: Passed}
	}
	return Result{Host: h, Status: ClassifyError(err), Err: err}
}

// ClassifyError reports whether a handshake error is a certificate
// verification failure or a network failure. It returns Passed for nil.
func ClassifyError(err error) Status {
	if err == nil {
		return Passed
	}
	var ver *tls.CertificateVerificationError
	if errors.As(err, &ver) {
		return CertFailure
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return CertFailure
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		return CertFailure
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return CertFailure
	}
	var roots x509.SystemRootsError
	if errors.As(err, &roots) {
		return CertFailure
	}
	return NetworkFailure
}

// HasCertFailures reports whether any result is a certificate failure.
func HasCertFailures(results []Result) bool {
	return len(CertFailures(results)) > 0
}

// CertFailures returns the hosts whose verification failed on the
// certificate, in order.
func CertFailures(results []Result) []Host {
	return hostsWith(results, CertFailure)
}

// NetworkFailures returns the hosts that could not be checked, in order.
func NetworkFailures(results []Result) []Host {
	return hostsWith(results, NetworkFailure)
}

func hostsWith(results []Result, s Status) []Host {
	var out []Host
	for _, r := range results {
		if r.Status == s {
			out = append(out, r.Host)
		}
	}
	return out
}
