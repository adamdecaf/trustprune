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

// Generates onecrl_blocklist.go from Mozilla OneCRL (Firefox Remote Settings).
//
// Issuer+serial records are matched by the certificate issuer DER and the
// serialNumber INTEGER content octets. subject+pubKeyHash records are
// matched as a pair: the subject DER and the SHA-256 of the
// SubjectPublicKeyInfo (the published pubKeyHash). Values come from the
// record bytes, never invented.
// Published records are included even when enabled is false. Run from the
// repository root:
//
//	make generate
//	CGO_ENABLED=0 go run pkg/allowlist/onecrl_gen.go -file pkg/allowlist/testdata/onecrl-records.json.gz -etag 1795116559417 -date 2026-11-19T19:29:19Z
//
// -file reads a local JSON snapshot (plain or gzip). When -file is empty,
// ONECRL_FILE is the same override. When both are empty, the generator
// downloads oneCRLRecordsURL. make generate passes the checked-in snapshot
// so it does not download.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"go/format"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

const (
	oneCRLTimeout    = 2 * time.Minute
	oneCRLRecordsURL = "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records"
	defaultOneCRLOut = "pkg/allowlist/onecrl_blocklist.go"
)

func main() {
	fileFlag := flag.String("file", os.Getenv("ONECRL_FILE"), "local OneCRL records JSON or gzip (default: $ONECRL_FILE, otherwise the Firefox Remote Settings URL)")
	outFlag := flag.String("out", defaultOneCRLOut, "Go source to write")
	etagFlag := flag.String("etag", "", "Remote Settings changeset timestamp or ETag recorded in the generated header")
	dateFlag := flag.String("date", "", "snapshot date recorded in the generated header (UTC RFC 3339 or YYYY-MM-DD)")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s", strings.Join(flag.Args(), " "))
	}
	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		log.Fatal("-out is empty")
	}

	body, srcLabel, err := loadOneCRLRecords(*fileFlag)
	if err != nil {
		log.Fatalf("error getting OneCRL records from %s, err=%v", srcLabel, err)
	}
	parsed, err := allowlist.ParseOneCRLRecords(srcLabel, body)
	if err != nil {
		log.Fatalf("error parsing OneCRL records from %s, err=%v", srcLabel, err)
	}
	if len(parsed.IssuerSerials) == 0 && len(parsed.SubjectSPKIs) == 0 {
		log.Fatalf("no OneCRL entries found in %s", srcLabel)
	}

	chromeN, denyN, bothN, eitherN := allowlist.OneCRLSubjectSPKIOverlap(parsed.SubjectSPKIs)

	when := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	etag := strings.TrimSpace(*etagFlag)
	date := strings.TrimSpace(*dateFlag)

	var buf strings.Builder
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

// Issuer DER + serial INTEGER content, and subject+pubKeyHash pairs, from
// Mozilla OneCRL (Firefox Remote Settings). See NOTICE.
// Source: %s
// Source snapshot: %s
`, oneCRLRecordsURL, srcLabel)
	if etag != "" {
		fmt.Fprintf(&buf, "// Remote Settings timestamp: %s\n", oneLine(etag))
	}
	if date != "" {
		fmt.Fprintf(&buf, "// Snapshot date: %s\n", oneLine(date))
	}
	fmt.Fprintf(&buf, `// Generated on %s, any modifications will be overwritten
// Issuer+serial entries match cert.RawIssuer and the TBSCertificate
// serialNumber INTEGER content octets. subject+pubKeyHash entries match
// only when cert.RawSubject equals the stored subject DER and the SHA-256
// of the SubjectPublicKeyInfo matches, the same comparison Firefox uses.
// Values are taken from the record bytes, never invented. All published
// records are included, including those with enabled set to false
// (Firefox applies them).
// %d records (%d enabled, %d disabled, %d duplicate keys dropped) produced
// %d issuer+serial entries and %d subject+pubKeyHash pairs. %d of those
// pairs have an SPKI that also appears on the Chromium standalone-key list
// or the built-in denylist (%d Chromium, %d denylist, %d on both). Those
// entries are kept so BlocklistNames can report the OneCRL source.
package allowlist

var onecrlIssuerSerials = []onecrlIssuerSerial{
`, when, parsed.Records, parsed.Enabled, parsed.Disabled, parsed.Duplicates, len(parsed.IssuerSerials), len(parsed.SubjectSPKIs), eitherN, chromeN, denyN, bothN)

	for _, it := range parsed.IssuerSerials {
		if it.Comment != "" {
			fmt.Fprintf(&buf, "\t// %s\n", oneLine(it.Comment))
		}
		fmt.Fprintf(&buf, "\t{`%s`, `%s`},\n", it.Issuer, it.Serial)
	}
	fmt.Fprintf(&buf, "}\n\n")
	fmt.Fprintf(&buf, "// onecrlSubjectSPKIs is each OneCRL subject+pubKeyHash pair.\n")
	fmt.Fprintf(&buf, "// A certificate matches when cert.RawSubject equals the subject\n")
	fmt.Fprintf(&buf, "// DER and the SHA-256 of its SubjectPublicKeyInfo equals the hash.\n")
	fmt.Fprintf(&buf, "var onecrlSubjectSPKIs = []onecrlSubjectSPKI{\n")
	for _, it := range parsed.SubjectSPKIs {
		if it.Comment != "" {
			fmt.Fprintf(&buf, "\t// %s\n", oneLine(it.Comment))
		}
		fmt.Fprintf(&buf, "\t{`%s`, `%s`},\n", it.Subject, it.SHA256)
	}
	fmt.Fprintf(&buf, "}\n")

	out, err := format.Source([]byte(buf.String()))
	if err != nil {
		log.Fatalf("error formatting output code, err=%v", err)
	}
	if err := os.WriteFile(outPath, out, 0o644); err != nil {
		log.Fatalf("error writing %s, err=%v", outPath, err)
	}
	fmt.Fprintf(os.Stderr, "OneCRL blocklist: %d issuer+serial, %d subject+pubKeyHash pairs written to %s from %s (%d records, %d enabled, %d disabled, %d dups dropped; pair SPKI overlap Chromium=%d denylist=%d both=%d either=%d)\n",
		len(parsed.IssuerSerials), len(parsed.SubjectSPKIs), outPath, srcLabel, parsed.Records, parsed.Enabled, parsed.Disabled, parsed.Duplicates, chromeN, denyN, bothN, eitherN)
}

func loadOneCRLRecords(path string) ([]byte, string, error) {
	path = strings.TrimSpace(path)
	if path != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, path, err
		}
		if len(body) == 0 {
			return nil, path, fmt.Errorf("empty OneCRL file %s", path)
		}
		return body, path, nil
	}
	body, err := getOneCRLRecords(oneCRLRecordsURL)
	if err != nil {
		return nil, oneCRLRecordsURL, err
	}
	return body, oneCRLRecordsURL, nil
}

func getOneCRLRecords(url string) ([]byte, error) {
	client := &http.Client{
		Timeout: oneCRLTimeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			ForceAttemptHTTP2: false,
		},
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "trustprune (https://github.com/adamdecaf/trustprune)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > 32<<20 {
		return nil, fmt.Errorf("response exceeds %d byte limit", 32<<20)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("empty response")
	}
	return body, nil
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
