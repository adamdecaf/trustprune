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

//go:build linux
// +build linux

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// A certificate symlinked from outside the CA directory is not rewritten by
// Remove: the write would follow the link, and the backup holds only the
// link. A symlink to a file inside the directory is still rewritten.
func TestLinuxRemove_LeavesSymlinksToOutsideTargetsAlone(t *testing.T) {
	s := linuxTestStore(t)
	installPassthroughSudo(t)
	certs := distinctStoreCerts(t, 3)

	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "external.pem")
	outsideBody := []byte(certPEM(t, certs[1]))
	if err := os.WriteFile(outside, outsideBody, 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	outsideLink := filepath.Join(s.ca.dir, "external-link.pem")
	if err := os.Symlink(outside, outsideLink); err != nil {
		t.Fatal(err)
	}

	inside := filepath.Join(s.ca.dir, "inside.pem")
	if err := os.WriteFile(inside, []byte(certPEM(t, certs[2])), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	insideLink := filepath.Join(s.ca.dir, "inside-link.pem")
	if err := os.Symlink("inside.pem", insideLink); err != nil {
		t.Fatal(err)
	}

	// Keep only certs[0]; every other certificate is removed.
	if err := s.Remove(allowlist.FromCertificates(certs[:1])); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(outsideBody) {
		t.Fatalf("external target %s was rewritten", outside)
	}
	if lst, err := os.Lstat(outsideLink); err != nil || lst.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link %s changed: %v", outsideLink, err)
	}

	for _, p := range []string{inside, insideLink} {
		parsed, err := certutil.FromFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed) != 0 {
			t.Fatalf("%s still holds %d certificates; a link inside the store should be rewritten", p, len(parsed))
		}
	}
}

// A CA file that is a hard link to a file outside the CA directory is
// replaced, not rewritten in place, so the outside file (which no backup
// holds) keeps its contents.
func TestLinuxRemove_BreaksHardLinksInsteadOfRewritingThem(t *testing.T) {
	s := linuxTestStore(t)
	installPassthroughSudo(t)
	certs := distinctStoreCerts(t, 2)

	outside := filepath.Join(t.TempDir(), "external.pem")
	body := []byte(certPEM(t, certs[1]))
	if err := os.WriteFile(outside, body, 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	linked := filepath.Join(s.ca.dir, "linked.pem")
	if err := os.Link(outside, linked); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}

	if err := s.Remove(allowlist.FromCertificates(certs[:1])); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("hard-linked file %s outside the CA directory was rewritten", outside)
	}
	parsed, err := certutil.FromFile(linked)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 0 {
		t.Fatalf("%s still holds %d certificates", linked, len(parsed))
	}
	st, err := os.Stat(linked)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("mode changed to %v", st.Mode().Perm())
	}
	ents, _ := os.ReadDir(s.ca.dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".trustprune-") {
			t.Fatalf("temp file %s left in the CA directory", e.Name())
		}
	}
}

// captureStdStreams runs fn with os.Stdout and os.Stderr redirected.
func captureStdStreams(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	er, ew, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origOut, origErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = ow, ew
	outC, errC := make(chan string), make(chan string)
	go func() { b, _ := io.ReadAll(or); outC <- string(b) }()
	go func() { b, _ := io.ReadAll(er); errC <- string(b) }()
	defer func() { os.Stdout, os.Stderr = origOut, origErr }()
	fn()
	_ = ow.Close()
	_ = ew.Close()
	return <-outC, <-errC
}

// The skipped-link note goes to stderr, so allowlist --format json leaves
// stdout as one JSON document.
func TestLinuxRemove_SkippedSymlinkNoteKeepsJSONStdoutClean(t *testing.T) {
	s := linuxTestStore(t)
	certs := distinctStoreCerts(t, 2)
	outside := filepath.Join(t.TempDir(), "external.pem")
	if err := os.WriteFile(outside, []byte(certPEM(t, certs[1])), 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.ca.dir, "external-link.pem")); err != nil {
		t.Fatal(err)
	}
	SetDryRun(true)
	SetAllowlistFormat("json")
	t.Cleanup(func() {
		SetDryRun(false)
		SetAllowlistFormat("")
		SetDryRunOutput(nil)
	})
	var rerr error
	stdout, stderr := captureStdStreams(t, func() {
		// The plan goes to stdout, as in the CLI.
		SetDryRunOutput(os.Stdout)
		rerr = s.Remove(allowlist.FromCertificates(certs[:1]))
	})
	if rerr != nil {
		t.Fatal(rerr)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, stdout)
	}
	if !strings.Contains(stderr, "leaving symlink") {
		t.Fatalf("stderr %q", stderr)
	}
}

// allowlist --count with a skipped outside symlink: stdout is exactly the
// removed count (a dry run and a real run), and the skip note is only on
// stderr. The count is printed the way the CLI prints it, from the stats the
// store records.
func TestLinuxRemove_SkippedSymlinkNoteKeepsCountStdoutClean(t *testing.T) {
	for _, tc := range []struct {
		name   string
		dryRun bool
		json   bool
	}{
		{name: "dry-run"},
		{name: "dry-run-json", dryRun: true, json: true},
		{name: "real"},
		{name: "real-json", json: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := linuxTestStore(t)
			if err := os.Remove(filepath.Join(s.ca.dir, "extra.crt")); err != nil {
				t.Fatal(err)
			}
			certs := distinctStoreCerts(t, 3)
			// example.crt holds certs[0] and is kept; removed.pem holds
			// certs[1] and is removed, so the count is 1.
			if err := os.WriteFile(filepath.Join(s.ca.dir, "removed.pem"), []byte(certPEM(t, certs[1])), 0o644); err != nil { //nolint:gosec // test fixture
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "external.pem")
			if err := os.WriteFile(outside, []byte(certPEM(t, certs[2])), 0o644); err != nil { //nolint:gosec // test fixture
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(s.ca.dir, "external-link.pem")); err != nil {
				t.Fatal(err)
			}

			SetDryRun(tc.dryRun)
			SetAllowlistCountOnly(true)
			if tc.json {
				SetAllowlistFormat("json")
			}
			t.Cleanup(func() {
				SetDryRun(false)
				SetAllowlistCountOnly(false)
				SetAllowlistFormat("")
				SetDryRunOutput(nil)
			})
			var rerr error
			stdout, stderr := captureStdStreams(t, func() {
				SetDryRunOutput(os.Stdout)
				rerr = s.Remove(allowlist.FromCertificates(certs[:1]))
				if rerr != nil {
					return
				}
				stats, ok := LastAllowlistStats()
				if !ok {
					rerr = errors.New("no allowlist stats")
					return
				}
				if tc.json {
					rerr = WriteAllowlistCountJSON(os.Stdout, stats.Removed)
				} else {
					fmt.Fprintln(os.Stdout, stats.Removed)
				}
			})
			if rerr != nil {
				t.Fatal(rerr)
			}
			want := "1\n"
			if tc.json {
				want = "{\n  \"count\": 1\n}\n"
			}
			if stdout != want {
				t.Fatalf("stdout = %q, want exactly %q", stdout, want)
			}
			if !strings.Contains(stderr, "leaving symlink") {
				t.Fatalf("stderr %q lacks the skip note", stderr)
			}
		})
	}
}
