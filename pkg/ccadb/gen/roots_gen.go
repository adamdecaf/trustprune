// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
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
//	make ccadb-roots
//	CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -file pkg/ccadb/testdata/ccadb-included-ca-certificates.csv
//
// -file reads a local CSV. make ccadb-roots passes the checked-in snapshot
// so it does not download. With -fetch the generator downloads ReportURL,
// replaces the snapshot with the download, and regenerates the table.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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
	fetchFlag := flag.Bool("fetch", false, "download the report and replace the snapshot before generating")
	urlFlag := flag.String("url", ccadb.ReportURL, "report URL to download with -fetch")
	snapshotOutFlag := flag.String("snapshot-out", ccadb.SnapshotPath, "where -fetch writes the downloaded snapshot")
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
		body, err = download(*urlFlag)
		if err != nil {
			log.Fatalf("error downloading CCADB included CA report: %v", err)
		}
		source = *urlFlag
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

	// The snapshot retrieval time changes only when -fetch downloads a new
	// report. Offline regeneration carries the previous value forward.
	// Without -fetch the retrieval time must come from the existing table.
	// Falling back to the generation time would make an old snapshot look
	// fresh, so offline generation fails when that value is unavailable.
	// -date only sets generatedAt. A fetch records the actual download
	// time, so a past -date cannot make a new snapshot look old.
	fetched := time.Now().UTC()
	if !*fetchFlag {
		prev, err := previousSnapshotFetchedAt(*outFlag)
		if err != nil {
			log.Fatalf("offline generation needs the snapshot retrieval time from %s: %v; restore that file from version control, or run with -fetch to download the report again", *outFlag, err)
		}
		fetched = prev
	}

	sum := sha256.Sum256(bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")))
	out, err := render(records, when, fetched, hex.EncodeToString(sum[:]))
	if err != nil {
		log.Fatalf("error formatting output: %v", err)
	}
	if *fetchFlag {
		if err := writeFileAtomic(*snapshotOutFlag, body); err != nil {
			log.Fatalf("error writing snapshot: %v", err)
		}
	}
	if err := writeFileAtomic(*outFlag, out); err != nil {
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

func render(records []ccadb.Record, when, fetched time.Time, snapshotSum string) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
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
// Regenerate with: make ccadb-roots (from the snapshot) or
// CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -fetch (download the current report).
// Generated on %s, any modifications will be overwritten
package ccadb

// generatedAt is when this table was generated, RFC 3339 UTC.
const generatedAt = %s

// snapshotFetchedAt is when the CSV snapshot was downloaded from CCADB,
// RFC 3339 UTC. Only -fetch updates it; offline regeneration keeps it.
const snapshotFetchedAt = %s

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
		strconv.Quote(when.Format(time.RFC3339)), strconv.Quote(fetched.Format(time.RFC3339)), strconv.Quote(ccadb.ReportURL), strconv.Quote(snapshotSum))
	for _, rec := range records {
		fmt.Fprintf(&buf, "\t%s: {Owner: %s, Name: %s, GeographicFocus: %s},\n",
			strconv.Quote(rec.SHA256), strconv.Quote(rec.Owner), strconv.Quote(rec.Name), strconv.Quote(rec.GeographicFocus))
	}
	fmt.Fprintf(&buf, "}\n")
	return format.Source(buf.Bytes())
}

var snapshotFetchedAtRE = regexp.MustCompile(`(?m)^const snapshotFetchedAt = "([^"]*)"`)

// previousSnapshotFetchedAt returns the snapshotFetchedAt constant in the
// existing generated file at path. It returns an error when the file does
// not exist, the constant is missing or empty, or the value is not RFC 3339.
func previousSnapshotFetchedAt(path string) (time.Time, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	m := snapshotFetchedAtRE.FindSubmatch(src)
	if m == nil {
		return time.Time{}, errors.New("no snapshotFetchedAt constant")
	}
	if len(m[1]) == 0 {
		return time.Time{}, errors.New("empty snapshotFetchedAt constant")
	}
	t, err := time.Parse(time.RFC3339, string(m[1]))
	if err != nil {
		return time.Time{}, fmt.Errorf("snapshotFetchedAt: %w", err)
	}
	return t.UTC(), nil
}

// writeFileAtomic writes data to a temporary file in the same directory and
// renames it over path, so an interrupted write does not leave path truncated
// or partially written.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}
