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

package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

func TestP256CALabelOnChainAndConnect(t *testing.T) {
	t.Parallel()
	now := time.Now()
	notBefore, notAfter := now.Add(-time.Hour), now.Add(365*24*time.Hour)
	leaf, ca := mintLeafAndCA(t, "leaf.example", "p256-root", notBefore, notAfter)

	table, err := formatConnectChainTable([]*x509.Certificate{leaf, ca})
	if err != nil {
		t.Fatal(err)
	}
	assertSubjectLabel(t, table, "leaf.example", "-")
	assertSubjectLabel(t, table, "p256-root", allowlist.ListLabelP256CA)

	presented, err := formatConnectPresentedText([]*x509.Certificate{leaf, ca}, []*x509.Certificate{ca}, x509.UnknownAuthorityError{}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	assertSubjectLabel(t, presented, "leaf.example", "not in store")
	assertSubjectLabel(t, presented, "p256-root", allowlist.ListLabelP256CA)

	// Intermediate P-256 under the same root.
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca2, caKey := mintCA(t, "p256-root2", notBefore, notAfter)
	inter := mintSigned(t, "p256-inter", ca2, caKey, &interKey.PublicKey)
	if !inter.IsCA {
		t.Fatal("intermediate should be a CA")
	}
	child := mintChild(t, "site.example", inter, interKey, notBefore, notAfter, true)
	out, err := formatConnectChainTable([]*x509.Certificate{child, inter, ca2})
	if err != nil {
		t.Fatal(err)
	}
	assertSubjectLabel(t, out, "site.example", "-")
	assertSubjectLabel(t, out, "p256-inter", allowlist.ListLabelP256CA)
	assertSubjectLabel(t, out, "p256-root2", allowlist.ListLabelP256CA)
	if strings.Count(out, allowlist.ListLabelP256CA) != 2 {
		t.Fatalf("want two p-256 ca labels:\n%s", out)
	}
}

func TestP256CALabelJSONNeverNull(t *testing.T) {
	t.Parallel()
	now := time.Now()
	leaf, ca := mintLeafAndCA(t, "json-leaf.example", "json-p256-root", now.Add(-time.Hour), now.Add(24*time.Hour))
	got, err := formatConnectPresentedJSON("https://json-leaf.example", []*x509.Certificate{leaf, ca}, 0, []*x509.Certificate{ca})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, `"labels": null`) {
		t.Fatalf("labels encoded as null:\n%s", got)
	}
	if !strings.Contains(got, `"labels": []`) || !strings.Contains(got, `"p-256 ca"`) {
		t.Fatalf("json =\n%s", got)
	}
}
