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
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	microsoftStatusColumn     = "Microsoft Status"
	microsoftSHA256Column     = "SHA-256 Fingerprint"
	microsoftCommonNameColumn = "CA Common Name or Certificate Name"
	microsoftOwnerColumn      = "CA Owner"

	microsoftStatusIncluded  = "Included"
	microsoftStatusDisabled  = "Disabled"
	microsoftStatusNotBefore = "NotBefore"
)

// MicrosoftDisabledItem is one Microsoft Trusted Root Program root whose
// status is Disabled in the CCADB Microsoft Included CA Certificate Report.
type MicrosoftDisabledItem struct {
	SHA256  string
	Comment string
}

// MicrosoftDisabledReport is the parse result of a CCADB Microsoft Included
// CA Certificate Report CSV. Items holds unique Disabled fingerprints in
// report order (first comment kept). Other fields are counts of non-empty
// data rows.
type MicrosoftDisabledReport struct {
	Items      []MicrosoftDisabledItem
	Rows       int
	Included   int
	Disabled   int
	NotBefore  int
	Other      int
	Duplicates int
}

// ParseMicrosoftDisabledRoots reads a CCADB Microsoft Included CA Certificate
// Report CSV from r and returns the lowercase SHA-256 fingerprints of roots
// whose Microsoft Status is "Disabled".
//
// Official report, listed from https://www.ccadb.org/rootstores/usage :
// https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV
//
// Only Status "Disabled" is included. "Included" roots are trusted by the
// Microsoft Trusted Root Program and are skipped. "NotBefore" is Microsoft
// date-constrained distrust, not a full disable, and is counted but not
// included. Fingerprints come from the "SHA-256 Fingerprint" column
// (lowercase hex, 64 characters). An empty or invalid fingerprint on a
// Disabled row is an error. No fingerprints are invented. This source is
// the CCADB report, not the Windows CTL CAB files
// (authrootstl.cab / disallowedcertstl.cab).
func ParseMicrosoftDisabledRoots(r io.Reader) (MicrosoftDisabledReport, error) {
	var out MicrosoftDisabledReport
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	header, err := cr.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: empty CSV")
		}
		return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: header: %w", err)
	}
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\ufeff")
	}
	statusIdx := csvColumnIndex(header, microsoftStatusColumn)
	if statusIdx < 0 {
		return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: missing %q column", microsoftStatusColumn)
	}
	fpIdx := csvColumnIndex(header, microsoftSHA256Column)
	if fpIdx < 0 {
		return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: missing %q column", microsoftSHA256Column)
	}
	nameIdx := csvColumnIndex(header, microsoftCommonNameColumn)
	ownerIdx := csvColumnIndex(header, microsoftOwnerColumn)

	seen := make(map[string]struct{})
	row := 1
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		row++
		if err != nil {
			return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: row %d: %w", row, err)
		}
		if csvRecordEmpty(rec) {
			continue
		}
		out.Rows++
		if statusIdx >= len(rec) || fpIdx >= len(rec) {
			return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: row %d: missing required columns", row)
		}
		status := strings.TrimSpace(rec[statusIdx])
		switch status {
		case microsoftStatusIncluded:
			out.Included++
			continue
		case microsoftStatusNotBefore:
			out.NotBefore++
			continue
		case microsoftStatusDisabled:
			out.Disabled++
		case "":
			return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: row %d: empty Microsoft Status", row)
		default:
			out.Other++
			continue
		}
		fp, err := normalizeCCADBFingerprint(rec[fpIdx])
		if err != nil {
			return MicrosoftDisabledReport{}, fmt.Errorf("microsoft disabled roots: row %d: %w", row, err)
		}
		if _, ok := seen[fp]; ok {
			out.Duplicates++
			continue
		}
		seen[fp] = struct{}{}
		out.Items = append(out.Items, MicrosoftDisabledItem{
			SHA256:  fp,
			Comment: microsoftDisabledComment(rec, nameIdx, ownerIdx),
		})
	}
	return out, nil
}

// MicrosoftDisabledOverlap counts how many embedded Microsoft Disabled
// fingerprints also appear on other trustprune lists (certificate
// SHA-256 only). any is the number of Microsoft fingerprints on at least
// one of those lists.
func MicrosoftDisabledOverlap() (chromium, mozilla, apple, ccadb, denylist, any int) {
	return MicrosoftDisabledOverlapOf(microsoftDisabledBlocklistedFingerprints)
}

// MicrosoftDisabledOverlapOf is MicrosoftDisabledOverlap for an arbitrary
// fingerprint list, used by the generator before the embedded list is written.
func MicrosoftDisabledOverlapOf(fps []string) (chromium, mozilla, apple, ccadb, denylist, any int) {
	in := func(list []string) map[string]struct{} {
		m := make(map[string]struct{}, len(list))
		for _, fp := range list {
			m[fp] = struct{}{}
		}
		return m
	}
	chromiumSet := in(blocklistedFingerprints)
	mozillaSet := in(mozillaBlocklistedFingerprints)
	appleSet := in(appleBlocklistedFingerprints)
	ccadbSet := in(ccadbRemovedBlocklistedFingerprints)
	denylistSet := make(map[string]struct{})
	for _, e := range deniedCerts {
		if e.fingerprint != "" {
			denylistSet[strings.ToLower(e.fingerprint)] = struct{}{}
		}
	}
	for _, fp := range fps {
		hit := false
		if _, ok := chromiumSet[fp]; ok {
			chromium++
			hit = true
		}
		if _, ok := mozillaSet[fp]; ok {
			mozilla++
			hit = true
		}
		if _, ok := appleSet[fp]; ok {
			apple++
			hit = true
		}
		if _, ok := ccadbSet[fp]; ok {
			ccadb++
			hit = true
		}
		if _, ok := denylistSet[fp]; ok {
			denylist++
			hit = true
		}
		if hit {
			any++
		}
	}
	return chromium, mozilla, apple, ccadb, denylist, any
}

func microsoftDisabledComment(rec []string, nameIdx, ownerIdx int) string {
	var name, owner string
	if nameIdx >= 0 && nameIdx < len(rec) {
		name = strings.TrimSpace(rec[nameIdx])
	}
	if ownerIdx >= 0 && ownerIdx < len(rec) {
		owner = strings.TrimSpace(rec[ownerIdx])
	}
	switch {
	case name != "" && owner != "" && !strings.EqualFold(name, owner):
		return owner + "; " + name
	case name != "":
		return name
	default:
		return owner
	}
}
