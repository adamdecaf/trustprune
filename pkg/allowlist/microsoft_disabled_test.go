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

package allowlist

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

const microsoftIncludedCSV = "testdata/microsoft-included-ca-certificates.csv"

func TestParseMicrosoftDisabledRoots_emptyAndBad(t *testing.T) {
	t.Parallel()

	if _, err := ParseMicrosoftDisabledRoots(strings.NewReader("")); err == nil {
		t.Fatal("empty CSV: expected error")
	}
	if _, err := ParseMicrosoftDisabledRoots(strings.NewReader("Subject,SHA-1 Fingerprint\nfoo,bar\n")); err == nil {
		t.Fatal("missing columns: expected error")
	}

	header := "Microsoft Status,SHA-256 Fingerprint,CA Common Name or Certificate Name,CA Owner\n"
	if _, err := ParseMicrosoftDisabledRoots(strings.NewReader(header + "Disabled,not-a-fingerprint,Bad,Owner\n")); err == nil {
		t.Fatal("invalid Disabled fingerprint: expected error")
	}
	if _, err := ParseMicrosoftDisabledRoots(strings.NewReader(header + "Disabled,,Empty,Owner\n")); err == nil {
		t.Fatal("empty Disabled fingerprint: expected error")
	}
	if _, err := ParseMicrosoftDisabledRoots(strings.NewReader(header + ",abababababababababababababababababababababababababababababababab,NoStatus,Owner\n")); err == nil {
		t.Fatal("empty status: expected error")
	}
}

func TestParseMicrosoftDisabledRoots_statusFilterAndDedupe(t *testing.T) {
	t.Parallel()

	disabled := strings.Repeat("ab", 32)
	included := strings.Repeat("cd", 32)
	notBefore := strings.Repeat("ef", 32)
	other := strings.Repeat("11", 32)
	csv := strings.Join([]string{
		"Microsoft Status,SHA-256 Fingerprint,CA Common Name or Certificate Name,CA Owner",
		"Included," + included + ",Included Root,Inc",
		"Disabled," + strings.ToUpper(disabled) + ",Disabled Root,Dis Owner",
		"NotBefore," + notBefore + ",NotBefore Root,NB",
		"Disabled," + disabled + ",Disabled Root Duplicate,Dis Owner",
		"Unknown," + other + ",Other Root,Other",
		"",
	}, "\n")
	rep, err := ParseMicrosoftDisabledRoots(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows != 5 || rep.Included != 1 || rep.Disabled != 2 || rep.NotBefore != 1 || rep.Other != 1 || rep.Duplicates != 1 {
		t.Fatalf("counts: %+v", rep)
	}
	if len(rep.Items) != 1 || rep.Items[0].SHA256 != disabled {
		t.Fatalf("items: %+v", rep.Items)
	}
	if !strings.Contains(rep.Items[0].Comment, "Disabled Root") {
		t.Fatalf("comment: %q", rep.Items[0].Comment)
	}
	if strings.Contains(rep.Items[0].Comment, "Duplicate") {
		t.Fatalf("kept second comment: %q", rep.Items[0].Comment)
	}
}

func TestParseMicrosoftDisabledRoots_testdata(t *testing.T) {
	t.Parallel()

	body, err := os.ReadFile(microsoftIncludedCSV)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ParseMicrosoftDisabledRoots(strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows != 550 || rep.Included != 316 || rep.Disabled != 205 || rep.NotBefore != 29 || rep.Other != 0 || rep.Duplicates != 0 {
		t.Fatalf("testdata counts: %+v", rep)
	}
	if len(rep.Items) != 205 {
		t.Fatalf("kept %d items, want 205", len(rep.Items))
	}

	got := make([]string, len(rep.Items))
	seen := make(map[string]struct{}, len(rep.Items))
	var comments []string
	for i, item := range rep.Items {
		if len(item.SHA256) != 64 {
			t.Fatalf("item %d fingerprint length %d", i, len(item.SHA256))
		}
		if item.SHA256 != strings.ToLower(item.SHA256) {
			t.Fatalf("item %d is not lowercase: %s", i, item.SHA256)
		}
		if _, ok := seen[item.SHA256]; ok {
			t.Fatalf("duplicate fingerprint %s", item.SHA256)
		}
		seen[item.SHA256] = struct{}{}
		got[i] = item.SHA256
		comments = append(comments, item.Comment)
	}

	// Well-known incident roots in the Microsoft Disabled set. Fingerprints
	// are read from the pinned CSV by this parser, not invented here.
	mustComment := []string{"WoSign", "CNNIC", "TrustCor", "Camerfirma"}
	joined := strings.Join(comments, "\n")
	for _, name := range mustComment {
		if !strings.Contains(joined, name) {
			t.Errorf("testdata missing expected Disabled root mention %q", name)
		}
	}

	sorted := append([]string(nil), got...)
	sort.Strings(sorted)
	if !reflect.DeepEqual(microsoftDisabledBlocklistedFingerprints, sorted) {
		t.Fatalf("generated list does not match parsed testdata (sorted)")
	}
	if !sort.StringsAreSorted(microsoftDisabledBlocklistedFingerprints) {
		t.Fatal("microsoftDisabledBlocklistedFingerprints is not sorted")
	}
	if len(microsoftDisabledBlocklistedFingerprints) != 205 {
		t.Fatalf("generated %d fingerprints, want 205", len(microsoftDisabledBlocklistedFingerprints))
	}
}

func TestMicrosoftDisabledOverlap(t *testing.T) {
	t.Parallel()

	chromium, mozilla, apple, ccadb, denylist, any := MicrosoftDisabledOverlap()
	if chromium != 14 || mozilla != 0 || apple != 31 || ccadb != 43 || denylist != 16 || any != 52 {
		t.Fatalf("overlap chromium=%d mozilla=%d apple=%d ccadb=%d denylist=%d any=%d",
			chromium, mozilla, apple, ccadb, denylist, any)
	}
}

func TestMicrosoftDisabledBlocklistedAndMatches(t *testing.T) {
	cert := mintBlocklistCA(t, "Microsoft disabled test CA", 77)
	fp := certutil.GetHexSHA256Fingerprint(*cert)
	if Blocklisted(cert) || len(BlocklistNames(cert)) != 0 {
		t.Fatalf("fresh cert should not be blocklisted: %v", BlocklistNames(cert))
	}

	al := Allowlist{Fingerprints: []string{fp}}
	if !al.Matches(cert) {
		t.Fatal("allowlisted cert should match before it is blocklisted")
	}

	t.Cleanup(AddBlocklistedForTest("microsoft", fp))
	if !Blocklisted(cert) {
		t.Fatal("expected Blocklisted after adding the Microsoft fingerprint")
	}
	names := BlocklistNames(cert)
	if len(names) != 1 || names[0] != BlocklistMicrosoft {
		t.Fatalf("BlocklistNames = %v", names)
	}
	ids := BlocklistIDs(cert)
	if len(ids) != 1 || ids[0] != "microsoft" {
		t.Fatalf("BlocklistIDs = %v", ids)
	}
	if al.Matches(cert) {
		t.Fatal("blocklisted cert should not match an allowlist")
	}
	labels := ListLabels(cert, cert.NotBefore.Add(time.Hour))
	wantLabel := ListBlocklistPrefix + "microsoft"
	found := false
	for _, l := range labels {
		if l == wantLabel {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ListLabels = %v, want %q", labels, wantLabel)
	}
}
