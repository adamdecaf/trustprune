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

package ccadb

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// ReportURL is the official CCADB Mozilla Included CA Certificate Report in
// CSV format, listed from https://www.ccadb.org/resources.
const ReportURL = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportCSVFormat"

// SnapshotPath is the checked-in copy of ReportURL that "make update-ccadb"
// reads, relative to the repository root.
const SnapshotPath = "pkg/ccadb/testdata/ccadb-included-ca-certificates.csv"

const (
	ownerColumn   = "Owner"
	nameColumn    = "Common Name or Certificate Name"
	sha256Column  = "SHA-256 Fingerprint"
	focusColumn   = "Geographic Focus"
	minReportRows = 1
)

// Record is one included root parsed from the CCADB report.
type Record struct {
	SHA256          string
	Owner           string
	Name            string
	GeographicFocus string
}

// ParseIncludedRoots reads a CCADB Mozilla Included CA Certificate Report CSV
// from r and returns one Record per root, sorted by SHA-256 fingerprint.
//
// Fingerprints are normalized to lowercase hex. It returns an error when a
// required column is missing, a fingerprint is not 64 hex characters, an
// owner is empty, a fingerprint appears twice with different data, or a
// Geographic Focus value contains text that UnknownFocusText reports.
func ParseIncludedRoots(r io.Reader) ([]Record, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	header, err := cr.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("ccadb included roots: empty CSV")
		}
		return nil, fmt.Errorf("ccadb included roots: header: %w", err)
	}
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\ufeff")
	}
	cols := map[string]int{}
	for _, name := range []string{ownerColumn, nameColumn, sha256Column, focusColumn} {
		idx := columnIndex(header, name)
		if idx < 0 {
			return nil, fmt.Errorf("ccadb included roots: missing column %q", name)
		}
		cols[name] = idx
	}
	need := 0
	for _, idx := range cols {
		if idx+1 > need {
			need = idx + 1
		}
	}

	byFP := map[string]Record{}
	line := 1
	for {
		row, err := cr.Read()
		line++
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("ccadb included roots: row %d: %w", line, err)
		}
		if len(row) < need {
			return nil, fmt.Errorf("ccadb included roots: row %d has %d fields, want at least %d", line, len(row), need)
		}
		rawFP := strings.TrimSpace(row[cols[sha256Column]])
		if rawFP == "" && strings.TrimSpace(row[cols[ownerColumn]]) == "" {
			continue
		}
		fp := NormalizeSHA256(rawFP)
		if fp == "" {
			return nil, fmt.Errorf("ccadb included roots: row %d: invalid SHA-256 fingerprint %q", line, rawFP)
		}
		rec := Record{
			SHA256:          fp,
			Owner:           strings.TrimSpace(row[cols[ownerColumn]]),
			Name:            strings.TrimSpace(row[cols[nameColumn]]),
			GeographicFocus: strings.Join(strings.Fields(row[cols[focusColumn]]), " "),
		}
		if rec.Owner == "" {
			return nil, fmt.Errorf("ccadb included roots: row %d (%s): empty owner", line, fp)
		}
		if unknown := UnknownFocusText(rec.GeographicFocus); unknown != "" {
			return nil, fmt.Errorf("ccadb included roots: row %d (%s): Geographic Focus %q has unrecognized text %q; add it to focusTerms in pkg/ccadb/country.go", line, fp, rec.GeographicFocus, unknown)
		}
		if prev, ok := byFP[fp]; ok {
			if prev != rec {
				return nil, fmt.Errorf("ccadb included roots: row %d: fingerprint %s appears twice with different data", line, fp)
			}
			continue
		}
		byFP[fp] = rec
	}
	if len(byFP) < minReportRows {
		return nil, errors.New("ccadb included roots: no roots found")
	}
	out := make([]Record, 0, len(byFP))
	for _, rec := range byFP {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SHA256 < out[j].SHA256 })
	return out, nil
}

func columnIndex(header []string, name string) int {
	for i, h := range header {
		if strings.EqualFold(strings.TrimSpace(h), name) {
			return i
		}
	}
	return -1
}
