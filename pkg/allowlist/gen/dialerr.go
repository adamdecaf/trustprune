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
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// failClass says why a host's certificate chain could not be read.
type failClass string

const (
	// failResolve is a name that does not resolve.
	failResolve failClass = "does not resolve"

	// failUnreachable is a refused connection or a timeout.
	failUnreachable failClass = "unreachable"

	// failUntrusted is a server that answered TLS with a certificate that
	// does not verify against the trust store used for the scan, such as one
	// issued by a private root.
	failUntrusted failClass = "certificate not trusted"

	// failTLS is any other connection or TLS error.
	failTLS failClass = "tls error"
)

// dialFailure is a classified dial error.
type dialFailure struct {
	class  failClass
	detail string
}

// classifyDialError sorts a TLS dial error into a class and a short reason
// that does not repeat the host name.
func classifyDialError(err error) dialFailure {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		// A lookup that timed out says nothing about whether the name exists.
		if dnsErr.IsTimeout {
			return dialFailure{class: failUnreachable, detail: "name lookup timed out"}
		}
		return dialFailure{class: failResolve, detail: "name does not resolve"}
	}

	var verr *tls.CertificateVerificationError
	if errors.As(err, &verr) {
		return dialFailure{class: failUntrusted, detail: untrustedDetail(verr)}
	}
	// Errors from a handshake that did not wrap the verification error.
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return dialFailure{class: failUntrusted, detail: err.Error()}
	}

	var netErr net.Error
	if refused(err) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return dialFailure{class: failUnreachable, detail: unreachableDetail(err)}
	}
	return dialFailure{class: failTLS, detail: err.Error()}
}

// wsaeconnrefused is WSAECONNREFUSED, the Windows refused-connection error,
// which is not the same value as syscall.ECONNREFUSED there.
const wsaeconnrefused = syscall.Errno(10061)

func refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaeconnrefused)
}

func unreachableDetail(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "connection timed out"
	}
	if refused(err) {
		return "connection refused"
	}
	return "connection failed"
}

// untrustedDetail names the issuer when the server sent a certificate.
func untrustedDetail(verr *tls.CertificateVerificationError) string {
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(verr.Err, &unknown):
		if len(verr.UnverifiedCertificates) > 0 {
			issuer := certutil.StringifyPKIXName(verr.UnverifiedCertificates[0].Issuer)
			return fmt.Sprintf("certificate issuer %s is not in the trust store", issuer)
		}
		return "certificate issuer is not in the trust store"
	case errors.As(verr.Err, &hostname):
		// Go checks the name before the chain, so a certificate with no
		// subject alternative names, only a Common Name, ends up here.
		detail := "certificate is not valid for this name"
		if c := hostname.Certificate; c != nil && len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 {
			detail = "certificate has no subject alternative names, only a Common Name"
		}
		if len(verr.UnverifiedCertificates) > 0 {
			detail += "; issuer " + certutil.StringifyPKIXName(verr.UnverifiedCertificates[0].Issuer)
		}
		return detail
	case errors.As(verr.Err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			return "certificate is expired or not yet valid"
		default:
			return "certificate is not valid"
		}
	}
	return verr.Err.Error()
}
