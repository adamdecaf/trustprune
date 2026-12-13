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

// Generates a baseline allowlist of Mozilla certdata.txt roots that
// actually anchor TLS chains of popular websites.
//
// The scan dials the network. make allowlists and make generate stay
// offline and do not run this tool. From the repository root:
//
//	make web-allowlist LIST=/path/to/tranco.csv LIST_ID=947L2 N=50000 \
//	  LIST_URL=https://tranco-list.eu/download/947L2/100000 \
//	  LIST_DATE='2026-11-27 (window 2026-10-29 to 2026-11-27)'
//	CGO_ENABLED=0 go run pkg/allowlist/web_allowlist_gen.go -list /path/to/tranco.csv \
//	  -certdata testdata/certdata.txt.gz -out docs/downloads/allowlists/web.yaml
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/allowlist/webscan"
)

const (
	defaultOut      = "docs/downloads/allowlists/web.yaml"
	defaultCertdata = "testdata/certdata.txt.gz"
)

func main() {
	listFlag := flag.String("list", "", "local top-sites CSV (rank,domain), as published by Tranco")
	nFlag := flag.Int("n", 0, "max sites to scan from the list (0 means the whole file)")
	thresholdFlag := flag.Int("threshold", 1, "include roots that anchored at least this many successful sites")
	certdataFlag := flag.String("certdata", defaultCertdata, "Mozilla certdata.txt or certdata.txt.gz used as the only trust store")
	outFlag := flag.String("out", defaultOut, "allowlist YAML to write")
	workersFlag := flag.Int("workers", 64, "concurrent TLS handshakes")
	timeoutFlag := flag.Duration("timeout", 8*time.Second, "per-site dial and handshake timeout")
	listNameFlag := flag.String("list-name", "Tranco", "source list name for the YAML header")
	listIDFlag := flag.String("list-id", "", "source list ID for the YAML header")
	listURLFlag := flag.String("list-url", "", "source list URL for the YAML header")
	listDateFlag := flag.String("list-date", "", "source list date or date window for the YAML header")
	checkpointFlag := flag.String("checkpoint", "", "checkpoint file (default: <out>.checkpoint; set to - to disable)")
	resumeFlag := flag.Bool("resume", false, "continue from the checkpoint, skipping hosts already recorded")
	rateFlag := flag.Float64("rate", 0, "max new hosts started per second (0 means unlimited; -workers still caps concurrency)")
	minSitesFlag := flag.Int("min-sites", 0, "fail before scanning when the list has fewer than this many names (0 disables)")
	regenTargetFlag := flag.String("regen-target", "", "make target named in the YAML header (default web-allowlist)")
	regenOutFlag := flag.String("regen-out", "", "repository path named in the YAML header (default docs/downloads/allowlists/web.yaml)")
	checkpointEveryFlag := flag.Int("checkpoint-every", 1000, "flush the checkpoint every this many newly completed hosts")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("unexpected arguments: %s", strings.Join(flag.Args(), " "))
	}

	listPath := strings.TrimSpace(*listFlag)
	if listPath == "" {
		log.Fatal("-list is required")
	}
	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		log.Fatal("-out is empty")
	}
	certdataPath := strings.TrimSpace(*certdataFlag)
	if certdataPath == "" {
		log.Fatal("-certdata is empty")
	}
	if *workersFlag < 1 {
		log.Fatal("-workers must be at least 1")
	}
	if *timeoutFlag <= 0 {
		log.Fatal("-timeout must be greater than 0")
	}
	threshold := *thresholdFlag
	if threshold < 1 {
		threshold = 1
	}

	hosts, listTotal, err := loadHosts(listPath, *nFlag)
	if err != nil {
		log.Fatalf("reading %s: %v", listPath, err)
	}
	if len(hosts) == 0 {
		log.Fatalf("no hosts in %s", listPath)
	}
	if *minSitesFlag > 0 && len(hosts) < *minSitesFlag {
		log.Fatalf("%s has %d names to scan (list has %d); -min-sites needs at least %d. Use a full list and a large enough -n", listPath, len(hosts), listTotal, *minSitesFlag)
	}
	if *rateFlag < 0 {
		log.Fatal("-rate must not be negative")
	}

	pool, known, certdataHash, err := webscan.LoadMozillaRootsFileSnapshot(certdataPath)
	if err != nil {
		log.Fatalf("loading mozilla roots from %s: %v", certdataPath, err)
	}
	checkpointPath, err := checkpointPathFor(*checkpointFlag, outPath)
	if err != nil {
		log.Fatal(err)
	}
	if checkpointPath != "" {
		same, err := webscan.SameFilePath(checkpointPath, outPath)
		if err != nil {
			log.Fatal(err)
		}
		if same {
			log.Fatalf("-checkpoint %s and -out %s are the same file; the checkpoint would overwrite or delete the output", checkpointPath, outPath)
		}
	}
	hdr := webscan.CheckpointHeader{
		Version:      webscan.CheckpointVersion,
		N:            len(hosts),
		Threshold:    threshold,
		HostsHash:    webscan.HostsHash(hosts),
		CertdataHash: certdataHash,
	}
	var (
		cf       *webscan.CheckpointFile
		existing []webscan.HostResult
	)
	if checkpointPath != "" {
		cf, existing, err = openOrCreateCheckpoint(checkpointPath, *resumeFlag, hdr)
		if err != nil {
			log.Fatal(err)
		}
		defer func() { _ = cf.Close() }()
	} else if *resumeFlag {
		log.Fatal("-resume requires a checkpoint file (do not set -checkpoint -)")
	}
	if *checkpointEveryFlag < 1 {
		log.Fatal("-checkpoint-every must be at least 1")
	}

	todo := webscan.Remaining(hosts, webscan.DoneSet(existing))
	log.Printf("loaded %d mozilla trusted-server roots from %s; scanning %d hosts (%d already in checkpoint, %d remaining) with %d workers, rate %s, timeout %s, threshold %d",
		len(known), certdataPath, len(hosts), len(existing), len(todo), *workersFlag, rateLabel(*rateFlag), *timeoutFlag, threshold)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	scanStart := time.Now()

	var (
		doneN     atomic.Int32
		succA     atomic.Int32
		dialA     atomic.Int32
		verifyA   atomic.Int32
		distrustA atomic.Int32
	)
	_, s0, d0, v0, x0, err := webscan.ApplyResults(existing, known)
	if err != nil {
		log.Fatalf("applying checkpoint %s: %v", checkpointPath, err)
	}
	succA.Store(int32(s0))
	dialA.Store(int32(d0))
	verifyA.Store(int32(v0))
	distrustA.Store(int32(x0))
	doneN.Store(int32(len(existing)))

	persist := func(batch []webscan.HostResult) error {
		if cf == nil {
			return nil
		}
		return cf.Append(batch)
	}
	scan := func(host string) webscan.HostResult {
		res := resultOf(host, pool, known, *timeoutFlag)
		n := int(doneN.Add(1))
		switch res.Kind {
		case webscan.KindSuccess:
			succA.Add(1)
		case webscan.KindDialFail:
			dialA.Add(1)
		case webscan.KindDistrusted:
			distrustA.Add(1)
		default:
			verifyA.Add(1)
		}
		if n%1000 == 0 || n == len(hosts) {
			s, d, v, x := succA.Load(), dialA.Load(), verifyA.Load(), distrustA.Load()
			elapsed := time.Since(scanStart)
			msg := fmt.Sprintf("progress %d/%d success=%d dial_fail=%d verify_fail=%d distrusted=%d elapsed=%s", n, len(hosts), s, d, v, x, elapsed.Round(time.Second))
			// Rate and ETA use hosts completed by this run, not hosts already
			// in the checkpoint, so a resumed run does not overstate the rate.
			newly := n - len(existing)
			if elapsed > 0 && newly > 0 && n < len(hosts) {
				rate := float64(newly) / elapsed.Seconds()
				remain := time.Duration(float64(len(hosts)-n)/rate) * time.Second
				msg += fmt.Sprintf(" rate=%.1f/s eta=%s", rate, remain.Round(time.Second))
			}
			log.Print(msg)
		}
		return res
	}

	var newResults []webscan.HostResult
	var scanErr error
	if len(todo) > 0 {
		newResults, scanErr = webscan.RunScanPaced(ctx, todo, *workersFlag, webscan.NewPacer(*rateFlag), scan, persist, *checkpointEveryFlag)
	}
	allResults := append(append([]webscan.HostResult(nil), existing...), newResults...)
	if scanErr != nil {
		if cf != nil {
			_ = cf.Close()
		}
		if errors.Is(scanErr, context.Canceled) {
			log.Printf("interrupted after %d/%d hosts; checkpoint written to %s (%d remaining). Re-run with -resume to continue.",
				len(allResults), len(hosts), checkpointPath, len(hosts)-len(allResults))
			os.Exit(130)
		}
		log.Fatalf("scan: %v", scanErr)
	}

	counts, success, dialFail, verifyFail, distrusted, err := webscan.ApplyResults(allResults, known)
	if err != nil {
		log.Fatal(err)
	}
	roots := omitBlockedRootCounts(counts.Above(threshold), known)
	observed := omitBlockedRootCounts(counts.All(), known)
	rep := webscan.Report{
		ListName:         strings.TrimSpace(*listNameFlag),
		ListID:           strings.TrimSpace(*listIDFlag),
		ListURL:          strings.TrimSpace(*listURLFlag),
		ListDate:         strings.TrimSpace(*listDateFlag),
		CertdataSource:   certdataPath,
		N:                len(hosts),
		ListTotal:        listTotal,
		Success:          success,
		Handshakes:       success + verifyFail + distrusted,
		Distrusted:       distrusted,
		Threshold:        threshold,
		RegenerateTarget: strings.TrimSpace(*regenTargetFlag),
		RegenerateOut:    strings.TrimSpace(*regenOutFlag),
		Roots:            roots,
		Observed:         observed,
	}
	body, err := rep.EncodeYAML()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(outPath, body, 0o644); err != nil {
		log.Fatalf("writing %s: %v", outPath, err)
	}
	if cf != nil {
		_ = cf.Close()
		if err := os.Remove(checkpointPath); err != nil && !os.IsNotExist(err) {
			log.Printf("wrote %s but could not remove checkpoint %s: %v", outPath, checkpointPath, err)
		}
	}

	log.Printf("wrote %s: success=%d/%d (%.1f%%) dial_fail=%d verify_fail=%d distrusted=%d roots_observed=%d roots_in_allowlist=%d (threshold >= %d)",
		outPath, success, len(hosts), 100*float64(success)/float64(len(hosts)), dialFail, verifyFail, distrusted, len(rep.Observed), len(rep.Roots), threshold)
	for i, rc := range rep.Observed {
		if i >= 10 {
			break
		}
		log.Printf("  %6d  %s  %s", rc.Sites, rc.SHA256, rc.Subject)
	}
}

func rateLabel(r float64) string {
	if r <= 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%g/s", r)
}

func loadHosts(path string, limit int) (hosts []string, total int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	raw, err := webscan.ParseTopSitesCSV(f, 0)
	if err != nil {
		return nil, 0, err
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, h := range raw {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	total = len(out)
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, total, nil
}

func checkpointPathFor(flagValue, outPath string) (string, error) {
	v := strings.TrimSpace(flagValue)
	if v == "-" {
		return "", nil
	}
	if v != "" {
		return v, nil
	}
	if strings.TrimSpace(outPath) == "" {
		return "", fmt.Errorf("-checkpoint default requires -out")
	}
	return outPath + ".checkpoint", nil
}

func openOrCreateCheckpoint(path string, resume bool, hdr webscan.CheckpointHeader) (*webscan.CheckpointFile, []webscan.HostResult, error) {
	_, err := os.Stat(path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	if exists && !resume {
		return nil, nil, fmt.Errorf("checkpoint %s already exists; pass -resume to continue or remove the file", path)
	}
	if exists && resume {
		cf, got, results, err := webscan.OpenCheckpoint(path)
		if err != nil {
			return nil, nil, err
		}
		if got.N != hdr.N || got.HostsHash != hdr.HostsHash {
			_ = cf.Close()
			return nil, nil, fmt.Errorf("checkpoint %s is for a different host list (n=%d hash=%s; this run n=%d hash=%s)", path, got.N, got.HostsHash, hdr.N, hdr.HostsHash)
		}
		if got.CertdataHash != hdr.CertdataHash {
			_ = cf.Close()
			return nil, nil, fmt.Errorf("checkpoint %s was written with a different trust store (certdata %s; this run %s); start a new scan or use the original certdata", path, webscan.ShortHash(got.CertdataHash), webscan.ShortHash(hdr.CertdataHash))
		}
		return cf, results, nil
	}
	if resume && !exists {
		log.Printf("no checkpoint at %s; starting a new scan", path)
	}
	cf, err := webscan.CreateCheckpoint(path, hdr)
	if err != nil {
		return nil, nil, err
	}
	return cf, nil, nil
}

func resultOf(host string, pool *x509.CertPool, known map[string]*webscan.Root, timeout time.Duration) webscan.HostResult {
	root, kind := scanHost(host, pool, known, timeout)
	res := webscan.HostResult{Host: host}
	switch kind {
	case resultSuccess:
		res.Kind = webscan.KindSuccess
		if root != nil {
			res.SHA256 = root.SHA256
		}
	case resultDialFail:
		res.Kind = webscan.KindDialFail
	case resultDistrusted:
		res.Kind = webscan.KindDistrusted
	default:
		res.Kind = webscan.KindVerifyFail
	}
	return res
}

type resultKind int

const (
	resultSuccess resultKind = iota
	resultDialFail
	resultVerifyFail
	resultDistrusted
)

func scanHost(host string, pool *x509.CertPool, known map[string]*webscan.Root, timeout time.Duration) (*webscan.Root, resultKind) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	addr := net.JoinHostPort(host, "443")
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, resultDialFail
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))

	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // verification is against the pinned Mozilla roots below
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, resultDialFail
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, resultVerifyFail
	}
	leaf := state.PeerCertificates[0]
	intermediates := state.PeerCertificates[1:]
	root, distrusted := webscan.VerifyChain(leaf, intermediates, host, pool, known, time.Time{})
	if distrusted {
		return root, resultDistrusted
	}
	if root == nil {
		return nil, resultVerifyFail
	}
	return root, resultSuccess
}

func omitBlockedRootCounts(in []webscan.RootCount, known map[string]*webscan.Root) []webscan.RootCount {
	out := make([]webscan.RootCount, 0, len(in))
	for _, rc := range in {
		if root, ok := known[rc.SHA256]; ok && allowlist.OmitFromShippedAllowlist(root.Cert) {
			continue
		}
		out = append(out, rc)
	}
	return out
}
