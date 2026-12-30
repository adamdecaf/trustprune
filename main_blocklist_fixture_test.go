// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// signBlocklistDataForTest writes a blocklist data file at path, signed
// with a fresh minisign key, and returns the public key file path.
// denied maps denylist fingerprints to names.
func signBlocklistDataForTest(t *testing.T, path, date string, fingerprints []string, denied map[string]string) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}

	type deniedEntry struct {
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
	}
	f := struct {
		Version      int           `json:"version"`
		Date         string        `json:"date"`
		Fingerprints []string      `json:"fingerprints,omitempty"`
		Denied       []deniedEntry `json:"denied,omitempty"`
	}{Version: 1, Date: date, Fingerprints: fingerprints}
	for fp, name := range denied {
		f.Denied = append(f.Denied, deniedEntry{Name: name, Fingerprint: fp})
	}
	body, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	sum := blake2b.Sum512(body)
	sig := ed25519.Sign(priv, sum[:])
	packet := make([]byte, 2+8+ed25519.SignatureSize)
	copy(packet[:2], "ED")
	copy(packet[2:10], id[:])
	copy(packet[10:], sig)
	comment := "timestamp:1"
	global := ed25519.Sign(priv, append(append([]byte{}, sig...), comment...))
	minisig := "untrusted comment: signature from minisign secret key " + fmt.Sprintf("%X", id) + "\n" +
		base64.StdEncoding.EncodeToString(packet) + "\n" +
		"trusted comment: " + comment + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n"
	if err := os.WriteFile(path+".minisig", []byte(minisig), 0o600); err != nil {
		t.Fatal(err)
	}

	raw := make([]byte, 2+8+ed25519.PublicKeySize)
	copy(raw[:2], "Ed")
	copy(raw[2:10], id[:])
	copy(raw[10:], pub)
	pubFile := "untrusted comment: minisign public key " + fmt.Sprintf("%X", id) + "\n" +
		base64.StdEncoding.EncodeToString(raw) + "\n"
	pubPath := filepath.Join(filepath.Dir(path), "blocklist-test.pub")
	if err := os.WriteFile(pubPath, []byte(pubFile), 0o600); err != nil {
		t.Fatal(err)
	}
	return pubPath
}

// blocklistTestCertificateForTest returns a fresh self-signed certificate
// and its SHA-256 fingerprint.
func blocklistTestCertificateForTest(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "blocklist cli test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, certutil.GetHexSHA256Fingerprint(*cert)
}
