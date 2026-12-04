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

package store

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestPartitionNewCerts(t *testing.T) {
	t.Parallel()

	existing := extraExampleCert(t)
	other, err := certutil.FromFile("../../testdata/lots.crt")
	if err != nil || len(other) < 2 {
		t.Fatalf("lots.crt: len=%d err=%v", len(other), err)
	}
	// Use a cert from lots.crt that is not example.crt.
	fresh := []*x509.Certificate{other[0]}
	if certutil.GetHexSHA256Fingerprint(*fresh[0]) == certutil.GetHexSHA256Fingerprint(*existing[0]) {
		fresh = []*x509.Certificate{other[1]}
	}

	add, present := partitionNewCerts(existing, existing)
	if len(add) != 0 || len(present) != 1 {
		t.Fatalf("all present: add=%d present=%d", len(add), len(present))
	}

	add, present = partitionNewCerts(existing, fresh)
	if len(add) != 1 || len(present) != 0 {
		t.Fatalf("all new: add=%d present=%d", len(add), len(present))
	}

	mixed := []*x509.Certificate{existing[0], fresh[0], existing[0]}
	add, present = partitionNewCerts(existing, mixed)
	if len(add) != 1 || len(present) != 2 {
		t.Fatalf("mixed: add=%d present=%d", len(add), len(present))
	}
	if certutil.GetHexSHA256Fingerprint(*add[0]) != certutil.GetHexSHA256Fingerprint(*fresh[0]) {
		t.Fatal("mixed should add the new cert once")
	}

	add, present = partitionNewCerts(nil, []*x509.Certificate{fresh[0], fresh[0]})
	if len(add) != 1 || len(present) != 1 {
		t.Fatalf("input dup: add=%d present=%d", len(add), len(present))
	}
}

func TestReportDryRunAddAlreadyPresent(t *testing.T) {
	certs := extraExampleCert(t)
	var buf bytes.Buffer
	SetDryRunOutput(&buf)
	defer SetDryRunOutput(nil)

	reportDryRunAdd("openssl", "/tmp/ca.pem", nil, certs)
	out := buf.String()
	if strings.Contains(out, "would add") {
		t.Fatalf("already-present dry-run should not say would add: %q", out)
	}
	if !strings.Contains(out, "dry-run: already present in openssl at /tmp/ca.pem") {
		t.Fatalf("missing already-present header: %q", out)
	}
	if !strings.Contains(out, "already present ") {
		t.Fatalf("missing already-present cert line: %q", out)
	}

	buf.Reset()
	fresh, err := certutil.FromFile("../../testdata/lots.crt")
	if err != nil || len(fresh) == 0 {
		t.Fatal(err)
	}
	reportDryRunAdd("openssl", "/tmp/ca.pem", fresh[:1], certs)
	out = buf.String()
	if !strings.Contains(out, "would add certificates to openssl") {
		t.Fatalf("mixed dry-run should still say would add: %q", out)
	}
	if !strings.Contains(out, "already present ") {
		t.Fatalf("mixed dry-run missing already present: %q", out)
	}
}
