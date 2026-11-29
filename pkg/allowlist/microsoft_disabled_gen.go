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
// +build ignore

// Generates microsoft_disabled_blocklist.go from the CCADB Microsoft
// Included CA Certificate Report CSV.
//
// Only rows whose Microsoft Status is "Disabled" are included. "Included"
// roots are skipped. "NotBefore" is date-constrained distrust and is not
// included. Fingerprints are the SHA-256 Fingerprint column, lowercase hex.
// Run from the repository root:
//
//	make denylists
//	CGO_ENABLED=0 go run pkg/allowlist/microsoft_disabled_gen.go -file pkg/allowlist/testdata/microsoft-included-ca-certificates.csv -date 2026-11-28
//
// -file reads a local CSV. When -file is empty, MICROSOFT_DISABLED_FILE is
// the same override. When both are empty, the generator downloads
// microsoftIncludedCSVURL. make denylists and make generate pass the
// checked-in CSV so they do not download.
package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"go/format"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

const (
	microsoftDisabledTimeout = 2 * time.Minute
	microsoftDisabledMaxCSV  = 32 << 20
)

var (
	// microsoftIncludedCSVURL is the official Microsoft Included CA
	// Certificate Report listed from https://www.ccadb.org/rootstores/usage
	microsoftIncludedCSVURL = "https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV"

	defaultMicrosoftDisabledOut = "pkg/allowlist/microsoft_disabled_blocklist.go"
)

func main() {
	fileFlag := flag.String("file", os.Getenv("MICROSOFT_DISABLED_FILE"), "local CCADB Microsoft Included CA Certificate Report CSV (default: $MICROSOFT_DISABLED_FILE, otherwise the official URL)")
	outFlag := flag.String("out", defaultMicrosoftDisabledOut, "Go source to write")
	dateFlag := flag.String("date", "", "report as-of date recorded in the generated header (for example 2026-11-28)")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s", strings.Join(flag.Args(), " "))
	}
	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		log.Fatal("-out is empty")
	}

	body, srcLabel, err := loadMicrosoftIncludedCSV(*fileFlag)
	if err != nil {
		log.Fatalf("error getting Microsoft included CA report from %s, err=%v", srcLabel, err)
	}
	rep, err := allowlist.ParseMicrosoftDisabledRoots(bytes.NewReader(body))
	if err != nil {
		log.Fatalf("error parsing Microsoft included CA report, err=%v", err)
	}
	if len(rep.Items) == 0 {
		log.Fatalf("no Disabled fingerprints found in %s", srcLabel)
	}

	items := append([]allowlist.MicrosoftDisabledItem(nil), rep.Items...)
	sort.Slice(items, func(i, j int) bool { return items[i].SHA256 < items[j].SHA256 })

	fps := make([]string, len(items))
	for i := range items {
		fps[i] = items[i].SHA256
	}
	chromium, mozilla, apple, ccadb, denylist, any := allowlist.MicrosoftDisabledOverlapOf(fps)
	when := time.Now().UTC().Format(time.RFC3339)
	asOf := strings.TrimSpace(*dateFlag)
	if asOf == "" {
		asOf = "unknown"
	}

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

// Fingerprints are derived from the Common CA Database (CCADB) Microsoft
// Included CA Certificate Report,
// %s
// listed from https://www.ccadb.org/rootstores/usage
// See NOTICE (CDLA-2.0 Permissive).
// Only roots whose Microsoft Status is "Disabled" are included.
// "Included" roots are skipped. "NotBefore" is Microsoft date-constrained
// distrust, not a full disable, and is omitted.
// Snapshot as of %s: %d data rows (%d Included, %d Disabled, %d NotBefore, %d other).
// %d unique Disabled fingerprints (duplicates dropped: %d).
// Overlap with other lists (certificate SHA-256): Chromium %d, Mozilla %d,
// Apple %d, CCADB removed %d, built-in denylist %d, any of those %d.
// Fingerprints are the SHA-256 Fingerprint column, lowercase hex.
// Generated on %s, any modifications will be overwritten
package allowlist
`, microsoftIncludedCSVURL, asOf, rep.Rows, rep.Included, rep.Disabled, rep.NotBefore, rep.Other, len(items), rep.Duplicates, chromium, mozilla, apple, ccadb, denylist, any, when)

	fmt.Fprintf(&buf, "var microsoftDisabledBlocklistedFingerprints = []string{\n")
	for _, item := range items {
		if c := oneMicrosoftLine(item.Comment); c != "" {
			fmt.Fprintf(&buf, "\t// %s\n", c)
		}
		fmt.Fprintf(&buf, "\t`%s`,\n", item.SHA256)
	}
	fmt.Fprintf(&buf, "}\n")

	out, err := format.Source(buf.Bytes())
	if err != nil {
		log.Fatalf("error formatting output code, err=%v", err)
	}
	if err := os.WriteFile(outPath, out, 0644); err != nil {
		log.Fatalf("error writing file, err=%v", err)
	}
	fmt.Fprintf(os.Stderr, "microsoft disabled CA blocklist: %d fingerprints written to %s from %s\n", len(items), outPath, srcLabel)
}

func oneMicrosoftLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t':
			return ' '
		default:
			return r
		}
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "*/", " ")
	return s
}

// loadMicrosoftIncludedCSV reads path when it is set, and otherwise
// downloads the official report URL. The returned label is the path or URL,
// for error messages.
func loadMicrosoftIncludedCSV(path string) ([]byte, string, error) {
	path = strings.TrimSpace(path)
	if path != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, path, err
		}
		if len(body) == 0 {
			return nil, path, fmt.Errorf("empty Microsoft included CA report %s", path)
		}
		if len(body) > microsoftDisabledMaxCSV {
			return nil, path, fmt.Errorf("Microsoft included CA report %s is larger than %d bytes", path, microsoftDisabledMaxCSV)
		}
		return body, path, nil
	}
	body, err := getMicrosoftIncludedCSV(microsoftIncludedCSVURL)
	if err != nil {
		return nil, microsoftIncludedCSVURL, err
	}
	return body, microsoftIncludedCSVURL, nil
}

func getMicrosoftIncludedCSV(u string) ([]byte, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, fmt.Errorf("getMicrosoftIncludedCSV: can't build request for %s: %w", u, err)
	}
	req.Close = true

	client := &http.Client{
		Timeout: microsoftDisabledTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: time.Minute,
			IdleConnTimeout:       time.Minute,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			if cerr := resp.Body.Close(); cerr != nil {
				log.Println(cerr)
			}
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("getMicrosoftIncludedCSV: unexpected status %s for %s", resp.Status, u)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, microsoftDisabledMaxCSV+1))
	if err != nil {
		return nil, fmt.Errorf("getMicrosoftIncludedCSV: reading body: %w", err)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("getMicrosoftIncludedCSV: empty body for %s", u)
	}
	if len(body) > microsoftDisabledMaxCSV {
		return nil, fmt.Errorf("getMicrosoftIncludedCSV: body for %s is larger than %d bytes", u, microsoftDisabledMaxCSV)
	}
	return body, nil
}
