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

package webscan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestHostsHashStableAndOrderSensitive(t *testing.T) {
	t.Parallel()
	a := []string{"a.example", "b.example"}
	b := []string{"a.example", "b.example"}
	c := []string{"b.example", "a.example"}
	if HostsHash(a) == "" || HostsHash(a) != HostsHash(b) {
		t.Fatalf("hash should be stable, got %q and %q", HostsHash(a), HostsHash(b))
	}
	if HostsHash(a) == HostsHash(c) {
		t.Fatal("hash should change when host order changes")
	}
	if HostsHash(nil) != HostsHash([]string{}) {
		t.Fatal("nil and empty lists should hash the same")
	}
}

func TestRemainingAndDoneSet(t *testing.T) {
	t.Parallel()
	hosts := []string{"a.example", "b.example", "c.example", "d.example"}
	done := DoneSet([]HostResult{
		{Host: "b.example", Kind: KindDialFail},
		{Host: "b.example", Kind: KindSuccess, SHA256: "ff"}, // first wins
		{Host: "d.example", Kind: KindSuccess, SHA256: "aa"},
	})
	if _, ok := done["b.example"]; !ok || len(done) != 2 {
		t.Fatalf("done=%v", done)
	}
	got := Remaining(hosts, done)
	want := []string{"a.example", "c.example"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("Remaining=%v, want %v", got, want)
	}
	if len(Remaining(hosts, nil)) != 4 {
		t.Fatal("nil done should keep all hosts")
	}
}

func TestApplyResultsAndIdenticalYAML(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rootA, _ := mintCAWithKey(t, "Root A", 1, now.Add(365*24*time.Hour))
	rootB, _ := mintCAWithKey(t, "Root B", 2, now.Add(365*24*time.Hour))
	known := map[string]*Root{
		fpOf(rootA): {Cert: rootA, SHA256: fpOf(rootA), Subject: certutil.StringifyPKIXName(rootA.Subject)},
		fpOf(rootB): {Cert: rootB, SHA256: fpOf(rootB), Subject: certutil.StringifyPKIXName(rootB.Subject)},
	}

	all := []HostResult{
		{Host: "a1.example", Kind: KindSuccess, SHA256: fpOf(rootA)},
		{Host: "a2.example", Kind: KindSuccess, SHA256: fpOf(rootA)},
		{Host: "b1.example", Kind: KindSuccess, SHA256: fpOf(rootB)},
		{Host: "down.example", Kind: KindDialFail},
		{Host: "bad.example", Kind: KindVerifyFail},
		{Host: "old.example", Kind: KindDistrusted},
	}
	// Split as if the run was interrupted after three hosts (completion order).
	first, second := all[:3], all[3:]
	countsAll, s0, d0, v0, x0, err := ApplyResults(all, known)
	if err != nil {
		t.Fatal(err)
	}
	counts1, s1, d1, v1, x1, err := ApplyResults(first, known)
	if err != nil {
		t.Fatal(err)
	}
	counts2, s2, d2, v2, x2, err := ApplyResults(second, known)
	if err != nil {
		t.Fatal(err)
	}
	if s0 != 3 || d0 != 1 || v0 != 1 || x0 != 1 {
		t.Fatalf("full tallies success=%d dial=%d verify=%d distrust=%d", s0, d0, v0, x0)
	}
	if s1+s2 != s0 || d1+d2 != d0 || v1+v2 != v0 || x1+x2 != x0 {
		t.Fatalf("split tallies do not add up")
	}
	for _, rc := range counts2.All() {
		for i := 0; i < rc.Sites; i++ {
			counts1.Add(known[rc.SHA256])
		}
	}
	repFull := reportFromCounts(countsAll, s0, x0, len(all), "testdata/certdata.txt.gz")
	repResume := reportFromCounts(counts1, s0, x0, len(all), "testdata/certdata.txt.gz")
	if !bytes.Equal(repFull.YAML(), repResume.YAML()) {
		t.Fatalf("resumed YAML differs from uninterrupted run:\n--- full ---\n%s\n--- resume ---\n%s", repFull.YAML(), repResume.YAML())
	}

	if _, _, _, _, _, err := ApplyResults([]HostResult{{Host: "x", Kind: KindSuccess, SHA256: "deadbeef"}}, known); err == nil {
		t.Fatal("expected error for unknown root fingerprint")
	}
	if _, _, _, _, _, err := ApplyResults([]HostResult{{Host: "x", Kind: KindSuccess}}, known); err == nil {
		t.Fatal("expected error for success without sha256")
	}
	if _, _, _, _, _, err := ApplyResults([]HostResult{{Host: "x", Kind: "nope"}}, known); err == nil {
		t.Fatal("expected error for unknown kind")
	}
}

func reportFromCounts(counts *Counts, success, distrusted, n int, certdata string) Report {
	return Report{
		ListName:       "Tranco",
		ListID:         "test",
		CertdataSource: certdata,
		N:              n,
		Success:        success,
		Distrusted:     distrusted,
		Threshold:      1,
		Roots:          counts.Above(1),
		Observed:       counts.All(),
	}
}

func TestCheckpointFileRoundTripAndTornLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.checkpoint")
	hosts := []string{"a.example", "b.example", "c.example"}
	hdr := CheckpointHeader{Version: CheckpointVersion, N: len(hosts), Threshold: 1, HostsHash: HostsHash(hosts)}
	cf, err := CreateCheckpoint(path, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCheckpoint(path, hdr); err == nil {
		t.Fatal("CreateCheckpoint should refuse to overwrite")
	}
	first := []HostResult{
		{Host: "a.example", Kind: KindSuccess, SHA256: "aa"},
		{Host: "b.example", Kind: KindDialFail},
	}
	if err := cf.Append(first); err != nil {
		t.Fatal(err)
	}
	if err := cf.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash: append a torn (no newline) last line.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"host":"c.example","kind":"verify_fail"`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	loadedHdr, loaded, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if loadedHdr.N != 3 || loadedHdr.HostsHash != hdr.HostsHash {
		t.Fatalf("header %+v", loadedHdr)
	}
	if len(loaded) != 2 || loaded[0].Host != "a.example" || loaded[1].Host != "b.example" {
		t.Fatalf("torn line was not dropped: %+v", loaded)
	}

	cf, openedHdr, opened, err := OpenCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if openedHdr.HostsHash != hdr.HostsHash || len(opened) != 2 {
		t.Fatalf("OpenCheckpoint hdr=%+v results=%+v", openedHdr, opened)
	}
	if err := cf.Append([]HostResult{{Host: "c.example", Kind: KindVerifyFail}}); err != nil {
		t.Fatal(err)
	}
	if err := cf.Close(); err != nil {
		t.Fatal(err)
	}
	_, final, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(final) != 3 || final[2].Host != "c.example" || final[2].Kind != KindVerifyFail {
		t.Fatalf("after resume append: %+v", final)
	}
}

func TestRunScanCancelResumeMatchesFull(t *testing.T) {
	t.Parallel()
	now := time.Now()
	rootA, _ := mintCAWithKey(t, "Root A", 11, now.Add(365*24*time.Hour))
	known := map[string]*Root{
		fpOf(rootA): {Cert: rootA, SHA256: fpOf(rootA), Subject: certutil.StringifyPKIXName(rootA.Subject)},
	}
	hosts := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"}
	kindOf := map[string]string{
		"a.example": KindSuccess,
		"b.example": KindDialFail,
		"c.example": KindSuccess,
		"d.example": KindVerifyFail,
		"e.example": KindSuccess,
		"f.example": KindDistrusted,
	}
	scan := func(host string) HostResult {
		r := HostResult{Host: host, Kind: kindOf[host]}
		if r.Kind == KindSuccess {
			r.SHA256 = fpOf(rootA)
		}
		return r
	}

	full, err := RunScan(context.Background(), hosts, 2, scan, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != len(hosts) {
		t.Fatalf("full scan got %d results", len(full))
	}

	// An interrupted run: the context is already cancelled, so no new host is
	// assigned. The checkpoint then holds a prefix of the results, which can
	// be empty. Record the first three hosts directly so the replay below
	// always starts from a partial checkpoint, independent of scheduling.
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.checkpoint")
	hdr := CheckpointHeader{N: len(hosts), Threshold: 1, HostsHash: HostsHash(hosts)}
	cf, err := CreateCheckpoint(path, hdr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cf.Close() }()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	interrupted, err := RunScan(cancelled, hosts, 2, scan, cf.Append, 2)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted run err=%v, want context.Canceled", err)
	}
	if len(interrupted) != 0 {
		t.Fatalf("interrupted run before any assignment returned %d results", len(interrupted))
	}
	prefix := make([]HostResult, 0, 3)
	for _, h := range hosts[:3] {
		prefix = append(prefix, scan(h))
	}
	if err := cf.Append(prefix); err != nil {
		t.Fatal(err)
	}
	if err := cf.Close(); err != nil {
		t.Fatal(err)
	}

	_, saved, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != len(prefix) {
		t.Fatalf("checkpoint has %d results, want %d", len(saved), len(prefix))
	}

	left := Remaining(hosts, DoneSet(saved))
	if len(left)+len(saved) != len(hosts) {
		t.Fatalf("remaining %d + done %d != %d", len(left), len(saved), len(hosts))
	}
	// Resume: open the same file, scan the rest, append.
	cf, _, _, err = OpenCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	rest, err := RunScan(context.Background(), left, 2, scan, cf.Append, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := cf.Close(); err != nil {
		t.Fatal(err)
	}
	if len(rest) != len(left) {
		t.Fatalf("resume scanned %d, want %d", len(rest), len(left))
	}

	_, combined, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(combined) != len(hosts) {
		t.Fatalf("combined checkpoint has %d, want %d", len(combined), len(hosts))
	}
	// Same hosts, same kinds, order may differ.
	if !sameResults(combined, full) {
		t.Fatalf("resumed results %+v do not match full %+v", combined, full)
	}

	cFull, s, _, _, x, err := ApplyResults(full, known)
	if err != nil {
		t.Fatal(err)
	}
	cPart, s2, _, _, x2, err := ApplyResults(combined, known)
	if err != nil {
		t.Fatal(err)
	}
	if s != s2 || x != x2 {
		t.Fatalf("tallies full success=%d distrust=%d resume success=%d distrust=%d", s, x, s2, x2)
	}
	rep1 := reportFromCounts(cFull, s, x, len(hosts), "testdata/certdata.txt.gz")
	rep2 := reportFromCounts(cPart, s2, x2, len(hosts), "testdata/certdata.txt.gz")
	if !bytes.Equal(rep1.YAML(), rep2.YAML()) {
		t.Fatalf("YAML mismatch\n--- full ---\n%s\n--- resume ---\n%s", rep1.YAML(), rep2.YAML())
	}
}

func sameResults(a, b []HostResult) bool {
	if len(a) != len(b) {
		return false
	}
	idx := make(map[string]HostResult, len(b))
	for _, r := range b {
		idx[r.Host] = r
	}
	for _, r := range a {
		o, ok := idx[r.Host]
		if !ok || o.Kind != r.Kind || o.SHA256 != r.SHA256 {
			return false
		}
	}
	return true
}

func TestLoadCheckpointRejectsBadVersion(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bad.checkpoint")
	if err := os.WriteFile(path, []byte("{\"version\":99,\"n\":1,\"hostsHash\":\"x\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCheckpoint(path); err == nil {
		t.Fatal("expected unsupported version error")
	}
}
