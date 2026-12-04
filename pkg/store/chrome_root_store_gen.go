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

// Generates chrome_root_store.pem and chrome_root_store_data.go from the
// Chrome Root Store files in the Chromium source tree,
// net/data/ssl/chrome_root_store: root_store.textproto (the list of trust
// anchors and the store version) and root_store.certs (their certificates).
//
// Every trust anchor in the textproto must have a certificate in the .certs
// file whose DER SHA-256 equals sha256_hex, in the same order, and every
// certificate must be named by the textproto. Any mismatch aborts the run.
// The files' git blob ids are recomputed and must equal -certs-blob and
// -textproto-blob, which are the ids Gitiles reports for the Chromium
// commit named by -commit.
//
// Run from the repository root:
//
//	make generate
//	CGO_ENABLED=0 go run pkg/store/chrome_root_store_gen.go -fetch
//
// Without -fetch the generator reads the checked-in copies under
// pkg/store/testdata/chrome_root_store and does not use the network.
// -fetch downloads the current main branch of Chromium from Gitiles into
// that directory first and fills in -commit, -date and the blob ids.
package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
)

const (
	gitilesBase = "https://chromium.googlesource.com/chromium/src/+"
	storeDir    = "net/data/ssl/chrome_root_store"
	maxFile     = 8 << 20
)

var (
	versionRe = regexp.MustCompile(`(?m)^version_major: (\d+)\s*$`)
	anchorRe  = regexp.MustCompile(`(?ms)^trust_anchors \{\n(.*?)^\}`)
	sha256Re  = regexp.MustCompile(`sha256_hex: "([0-9a-f]{64})"`)
)

func main() {
	dir := flag.String("dir", "pkg/store/testdata/chrome_root_store", "directory holding root_store.textproto and root_store.certs")
	fetch := flag.Bool("fetch", false, "download the files from Chromium main (Gitiles) into -dir first")
	commit := flag.String("commit", "", "Chromium src commit the files were read at")
	date := flag.String("date", "", "commit time (RFC 3339, UTC)")
	certsBlob := flag.String("certs-blob", "", "git blob id of root_store.certs at -commit")
	textprotoBlob := flag.String("textproto-blob", "", "git blob id of root_store.textproto at -commit")
	outPEM := flag.String("out-pem", "pkg/store/chrome_root_store.pem", "PEM bundle to write")
	outGo := flag.String("out-go", "pkg/store/chrome_root_store_data.go", "Go source to write")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s", strings.Join(flag.Args(), " "))
	}

	if *fetch {
		c, d, cb, tb, err := fetchFiles(*dir)
		if err != nil {
			log.Fatalf("fetch: %v", err)
		}
		*commit, *date, *certsBlob, *textprotoBlob = c, d, cb, tb
	}
	if *commit == "" || *date == "" || *certsBlob == "" || *textprotoBlob == "" {
		log.Fatal("-commit, -date, -certs-blob and -textproto-blob are required (or use -fetch)")
	}

	textproto := mustRead(filepath.Join(*dir, "root_store.textproto"))
	certsFile := mustRead(filepath.Join(*dir, "root_store.certs"))
	if got := gitBlobID(certsFile); got != *certsBlob {
		log.Fatalf("root_store.certs git blob id is %s, want %s", got, *certsBlob)
	}
	if got := gitBlobID(textproto); got != *textprotoBlob {
		log.Fatalf("root_store.textproto git blob id is %s, want %s", got, *textprotoBlob)
	}

	m := versionRe.FindSubmatch(textproto)
	if m == nil {
		log.Fatal("root_store.textproto has no version_major")
	}
	version, _ := strconv.Atoi(string(m[1]))

	var want []string
	for _, b := range anchorRe.FindAllSubmatch(textproto, -1) {
		s := sha256Re.FindSubmatch(b[1])
		if s == nil {
			log.Fatalf("trust_anchors block without sha256_hex: %q", b[1])
		}
		want = append(want, string(s[1]))
	}
	if len(want) == 0 {
		log.Fatal("no trust_anchors in root_store.textproto")
	}

	var out bytes.Buffer
	rest := certsFile
	var got []string
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			log.Fatalf("unexpected PEM type %q", blk.Type)
		}
		sum := sha256.Sum256(blk.Bytes)
		got = append(got, hex.EncodeToString(sum[:]))
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}); err != nil {
			log.Fatal(err)
		}
	}
	if len(got) != len(want) {
		log.Fatalf("root_store.certs has %d certificates, root_store.textproto has %d trust anchors", len(got), len(want))
	}
	seen := map[string]bool{}
	for i := range want {
		if got[i] != want[i] {
			log.Fatalf("certificate %d has SHA-256 %s, root_store.textproto says %s", i, got[i], want[i])
		}
		if seen[want[i]] {
			log.Fatalf("duplicate trust anchor %s", want[i])
		}
		seen[want[i]] = true
	}

	if err := os.WriteFile(*outPEM, out.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}

	var src bytes.Buffer
	fmt.Fprintf(&src, `// Copyright 2026 Adam Shannon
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

// The Chrome Root Store snapshot in chrome_root_store.pem comes from
// %s/%s/%s
// at Chromium src commit %s (%s):
// root_store.textproto (git blob %s) and root_store.certs (git blob %s).
// It holds the %d trust anchors (roots) of Chrome Root Store version %d.
// The intermediates the store lists for intermediate elision are not included.
// Generated by chrome_root_store_gen.go, any modifications will be overwritten
package store

// chromeRootStoreVersion is version_major of the snapshot.
const chromeRootStoreVersion = %d

// chromeRootStoreSource names the Chromium commit the snapshot was read at.
const chromeRootStoreSource = "chromium/src %s (%s)"

// chromeRootStoreSHA256 is the DER SHA-256 of every root in the snapshot, in
// the order of chrome_root_store.pem, as root_store.textproto lists them.
var chromeRootStoreSHA256 = []string{
`, gitilesBase, *commit, storeDir, *commit, *date, *textprotoBlob, *certsBlob, len(want), version, version, *commit, *date)
	for _, fp := range want {
		fmt.Fprintf(&src, "\t%q,\n", fp)
	}
	fmt.Fprintf(&src, "}\n")
	formatted, err := format.Source(src.Bytes())
	if err != nil {
		log.Fatalf("formatting generated source: %v", err)
	}
	if err := os.WriteFile(*outGo, formatted, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("chrome root store v%d: %d roots\n", version, len(want))
	fmt.Printf("offline pins for make generate:\n  -commit %s -date %s -certs-blob %s -textproto-blob %s\n", *commit, *date, *certsBlob, *textprotoBlob)
}

func mustRead(path string) []byte {
	bs, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	return bs
}

// gitBlobID is the id git gives a file's content.
func gitBlobID(content []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

var client = &http.Client{
	Timeout:   2 * time.Minute,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
}

func get(url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxFile))
}

// getJSON reads a Gitiles ?format=JSON response, which starts with ")]}'".
func getJSON(url string, v any) error {
	bs, err := get(url)
	if err != nil {
		return err
	}
	bs = bytes.TrimPrefix(bs, []byte(")]}'\n"))
	return json.Unmarshal(bs, v)
}

// fetchFiles downloads both files at the current Chromium main commit into
// dir and returns the commit, its time, and the two blob ids.
func fetchFiles(dir string) (commit, date, certsBlob, textprotoBlob string, err error) {
	var head struct {
		Commit    string `json:"commit"`
		Committer struct {
			Time string `json:"time"`
		} `json:"committer"`
	}
	if err = getJSON(gitilesBase+"/refs/heads/main?format=JSON", &head); err != nil {
		return
	}
	commit = head.Commit
	t, perr := time.Parse("Mon Jan 02 15:04:05 2006", head.Committer.Time)
	if perr != nil {
		err = perr
		return
	}
	date = t.UTC().Format(time.RFC3339)

	var tree struct {
		Entries []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"entries"`
	}
	if err = getJSON(fmt.Sprintf("%s/%s/%s/?format=JSON", gitilesBase, commit, storeDir), &tree); err != nil {
		return
	}
	blobs := map[string]string{}
	for _, e := range tree.Entries {
		blobs[e.Name] = e.ID
	}
	certsBlob, textprotoBlob = blobs["root_store.certs"], blobs["root_store.textproto"]
	if certsBlob == "" || textprotoBlob == "" {
		err = fmt.Errorf("commit %s has no root_store files", commit)
		return
	}
	// Download and decode both files before touching dir, so a failed
	// download cannot leave a new certs file next to the old textproto.
	names := []string{"root_store.certs", "root_store.textproto"}
	contents := make(map[string][]byte)
	for _, name := range names {
		var b64 []byte
		b64, err = get(fmt.Sprintf("%s/%s/%s/%s?format=TEXT", gitilesBase, commit, storeDir, name))
		if err != nil {
			return
		}
		var bs []byte
		bs, err = base64.StdEncoding.DecodeString(string(b64))
		if err != nil {
			return
		}
		contents[name] = bs
	}
	if err = os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp := make(map[string]string)
	defer func() {
		for _, p := range tmp {
			os.Remove(p) // only exists if a rename did not happen
		}
	}()
	for _, name := range names {
		var f *os.File
		f, err = os.CreateTemp(dir, name+".tmp*")
		if err != nil {
			return
		}
		tmp[name] = f.Name()
		_, werr := f.Write(contents[name])
		cerr := f.Close()
		if werr != nil || cerr != nil {
			err = fmt.Errorf("writing %s: %v %v", name, werr, cerr)
			return
		}
	}
	for _, name := range names {
		if err = os.Rename(tmp[name], filepath.Join(dir, name)); err != nil {
			return
		}
		delete(tmp, name)
	}
	return
}
