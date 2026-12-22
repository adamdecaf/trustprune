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

//go:build ignore

// Generates zz_generated_roots.go, the CCADB included-root metadata table
// (owner and Geographic Focus per root SHA-256), from the CCADB Mozilla
// Included CA Certificate Report CSV.
//
// Run from the repository root:
//
//	make update-ccadb
//	CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -file pkg/ccadb/testdata/ccadb-included-ca-certificates.csv
//
// -file reads a local CSV. make update-ccadb passes the checked-in snapshot
// so it does not download. With -fetch the generator downloads ReportURL,
// replaces the snapshot with the download, and regenerates the table.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"go/format"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/ccadb"
)

const (
	defaultOut     = "pkg/ccadb/zz_generated_roots.go"
	fetchTimeout   = 2 * time.Minute
	maxReportBytes = 32 << 20
)

func main() {
	log.SetFlags(0)
	fileFlag := flag.String("file", ccadb.SnapshotPath, "local CCADB Included CA Certificate Report CSV")
	fetchFlag := flag.Bool("fetch", false, "download "+ccadb.ReportURL+" and replace the snapshot before generating")
	outFlag := flag.String("out", defaultOut, "Go source to write")
	dateFlag := flag.String("date", "", "generation time as RFC 3339 (default: now)")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s", strings.Join(flag.Args(), " "))
	}

	var body []byte
	var err error
	source := *fileFlag
	if *fetchFlag {
		body, err = download(ccadb.ReportURL)
		if err != nil {
			log.Fatalf("error downloading CCADB included CA report: %v", err)
		}
		source = ccadb.ReportURL
	} else {
		body, err = os.ReadFile(*fileFlag)
		if err != nil {
			log.Fatalf("error reading CCADB included CA report: %v", err)
		}
	}
	records, err := ccadb.ParseIncludedRoots(bytes.NewReader(body))
	if err != nil {
		log.Fatalf("error parsing CCADB included CA report from %s: %v", source, err)
	}

	when := time.Now().UTC()
	if *dateFlag != "" {
		when, err = time.Parse(time.RFC3339, *dateFlag)
		if err != nil {
			log.Fatalf("invalid -date: %v", err)
		}
		when = when.UTC()
	}

	sum := sha256.Sum256(bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")))
	out, err := render(records, when, hex.EncodeToString(sum[:]))
	if err != nil {
		log.Fatalf("error formatting output: %v", err)
	}
	if *fetchFlag {
		if err := os.WriteFile(ccadb.SnapshotPath, body, 0o644); err != nil {
			log.Fatalf("error writing snapshot: %v", err)
		}
	}
	if err := os.WriteFile(*outFlag, out, 0o644); err != nil {
		log.Fatalf("error writing %s: %v", *outFlag, err)
	}
	fmt.Fprintf(os.Stderr, "ccadb included roots: %d roots written to %s from %s\n", len(records), *outFlag, source)
}

func download(u string) ([]byte, error) {
	client := &http.Client{Timeout: fetchTimeout}
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s for %s", resp.Status, u)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > maxReportBytes {
		return nil, fmt.Errorf("unexpected body size %d for %s", len(body), u)
	}
	return body, nil
}

func render(records []ccadb.Record, when time.Time, snapshotSum string) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `// Copyright 2026 Adam Shannon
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

// Owner and Geographic Focus metadata derived from the Common CA Database
// (CCADB) Mozilla Included CA Certificate Report,
// %s
// See NOTICE (CDLA-2.0 Permissive).
// Source snapshot: %s
// Regenerate with: make update-ccadb (from the snapshot) or
// CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -fetch (download the current report).
// Generated on %s, any modifications will be overwritten
package ccadb

// generatedAt is when this table was generated, RFC 3339 UTC.
const generatedAt = %s

// generatedSourceURL is the CCADB report this table was generated from.
const generatedSourceURL = %s

// generatedSnapshotSHA256 is the SHA-256 of the CSV snapshot this table was
// generated from, lowercase hex, with CRLF line endings normalized to LF so
// the value is the same on Windows checkouts.
const generatedSnapshotSHA256 = %s

type generatedRoot struct {
	Owner           string
	Name            string
	GeographicFocus string
}

// generatedRoots maps a root certificate SHA-256 fingerprint, lowercase hex,
// to its CCADB metadata.
var generatedRoots = map[string]generatedRoot{
`, ccadb.ReportURL, ccadb.SnapshotPath, when.Format(time.RFC3339),
		strconv.Quote(when.Format(time.RFC3339)), strconv.Quote(ccadb.ReportURL), strconv.Quote(snapshotSum))
	for _, rec := range records {
		fmt.Fprintf(&buf, "\t%s: {Owner: %s, Name: %s, GeographicFocus: %s},\n",
			strconv.Quote(rec.SHA256), strconv.Quote(rec.Owner), strconv.Quote(rec.Name), strconv.Quote(rec.GeographicFocus))
	}
	fmt.Fprintf(&buf, "}\n")
	return format.Source(buf.Bytes())
}
