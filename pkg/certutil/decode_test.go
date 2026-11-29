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

package certutil

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/mobileconfig"
)

func TestCertUtil__decodePEM(t *testing.T) {
	bs, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := Decode(bs)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 {
		t.Errorf("got %d", len(certs))
	}
}

func TestCertUtil__decodeNSS(t *testing.T) {
	f, err := os.Open("../../testdata/certdata.txt.gz")
	if err != nil {
		t.Fatal(err)
	}
	r, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := Decode(bs)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 113 {
		t.Errorf("got %d", len(certs))
	}
}

func TestCertUtil__decodeLots(t *testing.T) {
	bs, err := os.ReadFile("../../testdata/lots.crt")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := Decode(bs)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 5 {
		t.Fatalf("got %d certs, want 5", len(certs))
	}
	// First cert is the Entrust.net 2048 CA from the fixture.
	if got := GetHexSHA256Fingerprint(*certs[0]); got == "" {
		t.Fatal("empty sha256 fingerprint")
	}
	algo, bits := PublicKeyInfo(certs[0])
	if algo != "RSA" || bits != 2048 {
		t.Fatalf("key info = %s-%d, want RSA-2048", algo, bits)
	}
	if !certs[0].IsCA {
		t.Fatal("expected first lots.crt cert to be a CA")
	}
}

func TestCertUtil__decodeMobileconfig(t *testing.T) {
	cert := mintDecodeCA(t, "Profile Root", 7)
	body, err := mobileconfig.Encode([]*x509.Certificate{cert}, mobileconfig.EncodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Raw, cert.Raw) {
		t.Fatalf("got %d certs", len(got))
	}

	_, err = Decode([]byte("bplist00not-xml"))
	if !errors.Is(err, mobileconfig.ErrBinaryPlist) {
		t.Fatalf("bplist: %v", err)
	}
}

func mintDecodeCA(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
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
	return cert
}
