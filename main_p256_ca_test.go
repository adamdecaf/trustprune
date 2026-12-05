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

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestListChainConnectP256CALabels(t *testing.T) {
	now := time.Now()
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256CA := mintCLICert(t, &p256Key.PublicKey, p256Key, "cli-p256-root", true, now, nil)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mintCLILeaf(t, leafKey, p256CA, p256Key, "cli-p256-leaf", now)

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384CA := mintCLICert(t, &p384Key.PublicKey, p384Key, "cli-p384-root", true, now, nil)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := mintCLICert(t, &rsaKey.PublicKey, rsaKey, "cli-rsa-root", true, now, nil)

	dir := t.TempDir()
	listPEM := filepath.Join(dir, "store.pem")
	if err := certutil.ToFile(listPEM, []*x509.Certificate{p256CA, leaf, p384CA, rsaCA}); err != nil {
		t.Fatal(err)
	}
	leafPEM := filepath.Join(dir, "leaf.pem")
	if err := certutil.ToFile(leafPEM, []*x509.Certificate{leaf}); err != nil {
		t.Fatal(err)
	}
	caPEM := filepath.Join(dir, "ca.pem")
	if err := certutil.ToFile(caPEM, []*x509.Certificate{p256CA}); err != nil {
		t.Fatal(err)
	}

	bin := cliBinary(t)
	home := t.TempDir()

	list := runCLI(t, bin, home, "list", "--file", listPEM)
	if list.code != 0 {
		t.Fatalf("list code=%d stderr=%s", list.code, list.stderr)
	}
	if !hasP256CALabel(rowForSubject(t, list.stdout, "cli-p256-root")) {
		t.Fatalf("list missing p-256 ca on the CA:\n%s", list.stdout)
	}
	if hasP256CALabel(rowForSubject(t, list.stdout, "cli-p256-leaf")) {
		t.Fatalf("list labeled the P-256 leaf:\n%s", list.stdout)
	}
	if hasP256CALabel(rowForSubject(t, list.stdout, "cli-p384-root")) {
		t.Fatalf("list labeled the P-384 CA:\n%s", list.stdout)
	}
	if hasP256CALabel(rowForSubject(t, list.stdout, "cli-rsa-root")) {
		t.Fatalf("list labeled the RSA CA:\n%s", list.stdout)
	}

	listJSON := runCLI(t, bin, home, "list", "--file", listPEM, "--format", "json")
	if listJSON.code != 0 {
		t.Fatalf("list json code=%d stderr=%s", listJSON.code, listJSON.stderr)
	}
	var rows []struct {
		Subject string   `json:"subject"`
		Labels  []string `json:"labels"`
	}
	if err := json.Unmarshal([]byte(listJSON.stdout), &rows); err != nil {
		t.Fatal(err)
	}
	byName := map[string][]string{}
	for _, r := range rows {
		byName[r.Subject] = r.Labels
	}
	if !containsLabel(byName["cli-p256-root"], "p-256 ca") {
		t.Fatalf("json labels for P-256 CA: %v\n%s", byName, listJSON.stdout)
	}
	if containsLabel(byName["cli-p256-leaf"], "p-256 ca") {
		t.Fatalf("json labeled the leaf: %v", byName)
	}

	chain := runCLI(t, bin, home, "chain", "--app", "openssl", "--bundle", caPEM, "--file", leafPEM)
	if chain.code != 0 {
		t.Fatalf("chain code=%d stderr=%s stdout=%s", chain.code, chain.stderr, chain.stdout)
	}
	if !hasP256CALabel(rowForSubject(t, chain.stdout, "cli-p256-root")) {
		t.Fatalf("chain missing p-256 ca on the CA:\n%s", chain.stdout)
	}
	if hasP256CALabel(rowForSubject(t, chain.stdout, "cli-p256-leaf")) {
		t.Fatalf("chain labeled the leaf:\n%s", chain.stdout)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leaf.Raw, p256CA.Raw},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	conn := runCLI(t, bin, home, "connect", "-v", "--app", "openssl", "--bundle", caPEM, srv.URL)
	if conn.code != 0 {
		t.Fatalf("connect code=%d stderr=%s stdout=%s", conn.code, conn.stderr, conn.stdout)
	}
	if !hasP256CALabel(rowForSubject(t, conn.stdout, "cli-p256-root")) {
		t.Fatalf("connect missing p-256 ca on the CA:\n%s", conn.stdout)
	}
	if hasP256CALabel(rowForSubject(t, conn.stdout, "cli-p256-leaf")) {
		t.Fatalf("connect labeled the leaf:\n%s", conn.stdout)
	}
}

func mintCLICert(t *testing.T, pub, signer any, cn string, isCA bool, now time.Time, parent *x509.Certificate) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	issuer := parent
	if issuer == nil {
		issuer = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func mintCLILeaf(t *testing.T, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, cn string, now time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func rowForSubject(t *testing.T, out, subject string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		if name[0] >= '0' && name[0] <= '9' {
			name = fields[1]
		}
		if name == subject {
			return strings.TrimSpace(line)
		}
	}
	t.Fatalf("no row for %q:\n%s", subject, out)
	return ""
}

func hasP256CALabel(row string) bool {
	return strings.Contains(row, "p-256 ca")
}

func containsLabel(labels []string, want string) bool {
	for _, l := range labels {
		if l == want {
			return true
		}
	}
	return false
}
