// Copyright 2018 Adam Shannon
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

package store

import (
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

var (
	dryRunMu           sync.Mutex
	dryRun             bool
	dryRunVerbose      bool
	dryRunOut          io.Writer = os.Stdout
	forceRestore       bool
	allowlistCountOnly bool
	allowlistFormat    string
	allowlistStats     *AllowlistStats
)

// Allowlist output formats for --format.
const (
	AllowlistFormatTable = "table"
	AllowlistFormatJSON  = "json"
)

// AllowlistStats is the classification recorded by the latest allowlist Remove
// that got far enough to decide what to keep. Unmatched lists allowlist
// fingerprints that equaled no certificate the store considered, in file
// order, without duplicates.
type AllowlistStats struct {
	Kept           int
	Removed        int
	Unmatched      []string
	Blocked        int
	BlockedSources []string
}

// SetDryRun enables or disables dry-run mode for store mutations.
// When enabled, Add/Remove/Backup/Restore report what they would do and
// make no writes to certificate stores (and create no backup directories).
func SetDryRun(v bool) {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	dryRun = v
}

// DryRun reports whether store mutations are currently in dry-run mode.
func DryRun() bool {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	return dryRun
}

// SetDryRunVerbose controls per-certificate detail lines in allowlist Remove
// dry-run plans. Add, backup, and restore ignore it. The default is false.
func SetDryRunVerbose(v bool) {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	dryRunVerbose = v
}

// DryRunVerbose reports whether allowlist dry-run plans include
// per-certificate remove and keep detail lines.
func DryRunVerbose() bool {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	return dryRunVerbose
}

// SetForceRestore allows Restore to write a backup into a different store path
// than the one recorded when the backup was taken (java, certifi, an explicit
// openssl PEM via -bundle, and an NSS profile). It also allows an NSS backup
// that has no recorded profile, and allows allowlist to change an NSS
// directory whose only backup was recorded for a different directory.
func SetForceRestore(v bool) {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	forceRestore = v
}

// ForceRestore reports whether cross-path restores are allowed.
func ForceRestore() bool {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	return forceRestore
}

// SetAllowlistCountOnly makes allowlist print only the number of certificates
// removed or untrusted. The store still applies the change unless dry-run is
// also set. The plan, unmatched list, and success line are omitted.
func SetAllowlistCountOnly(v bool) {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	allowlistCountOnly = v
}

// AllowlistCountOnly reports whether allowlist output is only the removed count.
// SetAllowlistFormat selects the allowlist dry-run and --count output
// format. "" and "table" are the default text plan. "json" writes a
// pretty-printed plan (or {"count": N} with --count).
func SetAllowlistFormat(format string) {
	dryRunMu.Lock()
	allowlistFormat = format
	dryRunMu.Unlock()
}

// AllowlistFormat is the format last set by SetAllowlistFormat.
func AllowlistFormat() string {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	return allowlistFormat
}

func AllowlistCountOnly() bool {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	return allowlistCountOnly
}

// ResetAllowlistStats drops the classification recorded by the previous Remove.
func ResetAllowlistStats() {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	allowlistStats = nil
}

// LastAllowlistStats returns the classification recorded by the latest Remove.
// ok is false when that Remove did not record one.
func LastAllowlistStats() (AllowlistStats, bool) {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	if allowlistStats == nil {
		return AllowlistStats{}, false
	}
	out := *allowlistStats
	if len(out.Unmatched) > 0 {
		out.Unmatched = append([]string(nil), out.Unmatched...)
	}
	if len(out.BlockedSources) > 0 {
		out.BlockedSources = append([]string(nil), out.BlockedSources...)
	}
	return out, true
}

func recordAllowlistStats(kept, removed int, unmatched []string, blocked int, blockedSources []string) {
	var copied, sources []string
	if len(unmatched) > 0 {
		copied = append([]string(nil), unmatched...)
	}
	if len(blockedSources) > 0 {
		sources = append([]string(nil), blockedSources...)
	}
	dryRunMu.Lock()
	allowlistStats = &AllowlistStats{
		Kept:           kept,
		Removed:        removed,
		Unmatched:      copied,
		Blocked:        blocked,
		BlockedSources: sources,
	}
	dryRunMu.Unlock()
}

// AllowlistSummaryLine is the final line of a real allowlist run.
// When unmatched is greater than zero, the count is appended so a
// non-verbose run still reports fingerprints that matched nothing.
// When blocked is greater than zero, the count of allowlisted
// certificates a built-in denylist or blocklist still removed is
// appended, with the short source names in parentheses.
func AllowlistSummaryLine(removed, kept, unmatched, blocked int, blockedSources []string) string {
	s := fmt.Sprintf("%d removed, %d kept", removed, kept)
	if unmatched > 0 {
		s += fmt.Sprintf(", %d unmatched", unmatched)
	}
	s += allowlistBlockedClause(blocked, blockedSources)
	return s
}

// AllowlistDryRunSummaryLine is the final line of an allowlist dry-run plan.
func AllowlistDryRunSummaryLine(kept, removed, unmatched, blocked int, blockedSources []string) string {
	s := fmt.Sprintf("dry-run: %d kept, %d removed", kept, removed)
	if unmatched > 0 {
		s += fmt.Sprintf(", %d unmatched", unmatched)
	}
	s += allowlistBlockedClause(blocked, blockedSources)
	return s
}

func allowlistBlockedClause(blocked int, sources []string) string {
	if blocked <= 0 {
		return ""
	}
	src := strings.Join(sources, ", ")
	if src == "" {
		src = "blocklist"
	}
	return fmt.Sprintf(", %d allowlisted but blocked (%s)", blocked, src)
}

// AllowlistedButBlocked counts certificates that the allowlist names
// but a built-in denylist or blocklist still caused to be removed,
// or that strict mode dropped because the certificate is a CA with
// an ECDSA P-256 key, or that strict-keys mode dropped because the
// certificate is a CA with an RSA-2048 key. Sources are unique short
// names in a stable order: deny, then the BlocklistIDs order (chromium,
// mozilla, onecrl, apple, ccadb, microsoft), then "p256-ca" when
// strict mode applies, then "rsa2048-ca" when strict-keys mode applies.
func AllowlistedButBlocked(al allowlist.Allowlist, removed []*x509.Certificate) (int, []string) {
	var n int
	hasDeny := false
	hasP256 := false
	hasRSA2048 := false
	blocklistSeen := make(map[string]struct{})
	for _, c := range removed {
		if c == nil || !al.Named(c) {
			continue
		}
		blocked := false
		if denied, _ := allowlist.Denied(c); denied {
			blocked = true
			hasDeny = true
		}
		for _, id := range allowlist.BlocklistIDs(c) {
			blocked = true
			blocklistSeen[id] = struct{}{}
		}
		if al.Strict() && certutil.HasECDSAP256CAKey(c) {
			blocked = true
			hasP256 = true
		}
		if al.StrictKeys() && certutil.HasRSA2048CAKey(c) {
			blocked = true
			hasRSA2048 = true
		}
		if blocked {
			n++
		}
	}
	var sources []string
	if hasDeny {
		sources = append(sources, "deny")
	}
	// Documented BlocklistIDs order, independent of the order of removed.
	for _, id := range []string{"chromium", "mozilla", "onecrl", "apple", "ccadb", "microsoft"} {
		if _, ok := blocklistSeen[id]; ok {
			sources = append(sources, id)
			delete(blocklistSeen, id)
		}
	}
	if len(blocklistSeen) > 0 {
		extra := make([]string, 0, len(blocklistSeen))
		for id := range blocklistSeen {
			extra = append(extra, id)
		}
		sort.Strings(extra)
		sources = append(sources, extra...)
	}
	if hasP256 {
		sources = append(sources, allowlist.ListLabelP256CA)
	}
	if hasRSA2048 {
		sources = append(sources, allowlist.ListLabelRSA2048CA)
	}
	return n, sources
}

// RemoveReasonSuffix is appended to a verbose remove/distrust line.
// Certificates not named in the allowlist are labeled "not in allowlist".
// Denylist and blocklist hits use the same labels as list (deny,
// distrusted, blocklist:<id>).
// RemoveReasons are the dry-run / verbose labels for why a certificate was
// removed or distrusted: "not in allowlist" when it is not named, then the
// same list labels as list (deny, distrusted, blocklist:<id>).
func RemoveReasons(c *x509.Certificate, al allowlist.Allowlist) []string {
	if c == nil {
		return nil
	}
	var parts []string
	if !al.Named(c) {
		parts = append(parts, "not in allowlist")
	}
	parts = append(parts, allowlist.ListLabels(c, time.Time{})...)
	if al.StrictKeys() && certutil.HasRSA2048CAKey(c) {
		parts = append(parts, allowlist.ListLabelRSA2048CA)
	}
	return parts
}

// RemoveReasonSuffix is appended to a verbose remove/distrust line.
func RemoveReasonSuffix(c *x509.Certificate, al allowlist.Allowlist) string {
	parts := RemoveReasons(c, al)
	if len(parts) == 0 {
		return ""
	}
	return " [" + allowlist.JoinLabels(parts) + "]"
}

// dryRunDetail is one verbose dry-run line. cert, when set, is the
// certificate the line describes, so remove reasons are applied by
// identity rather than by searching the text for a fingerprint.
type dryRunDetail struct {
	text string
	cert *x509.Certificate
}

func dryRunText(text string) dryRunDetail {
	return dryRunDetail{text: text}
}

func dryRunCertLine(text string, cert *x509.Certificate) dryRunDetail {
	return dryRunDetail{text: text, cert: cert}
}

func dryRunTexts(lines ...string) []dryRunDetail {
	out := make([]dryRunDetail, len(lines))
	for i, line := range lines {
		out[i] = dryRunText(line)
	}
	return out
}

func appendDryRunTexts(details []dryRunDetail, lines ...string) []dryRunDetail {
	return append(details, dryRunTexts(lines...)...)
}

func reportDryRunCertDetails(prefix string, certs []*x509.Certificate) []dryRunDetail {
	out := make([]dryRunDetail, 0, len(certs))
	for i := range certs {
		out = append(out, dryRunCertLine(fmt.Sprintf("%s %s", prefix, formatCertLine(certs[i])), certs[i]))
	}
	return out
}

func withRemoveReasons(details []dryRunDetail, al allowlist.Allowlist) []string {
	out := make([]string, len(details))
	for i, d := range details {
		out[i] = d.text
		if d.cert == nil {
			continue
		}
		if s := RemoveReasonSuffix(d.cert, al); s != "" && !strings.HasSuffix(d.text, s) {
			out[i] = d.text + s
		}
	}
	return out
}

// WriteUnmatchedAllowlist lists fingerprints that matched no certificate.
// It writes nothing when unmatched is empty, so a fully matching allowlist
// does not gain a section. Callers print this only with -v / --verbose.
func WriteUnmatchedAllowlist(w io.Writer, unmatched []string) {
	if w == nil || len(unmatched) == 0 {
		return
	}
	fmt.Fprintln(w, "Unmatched allowlist entries:")
	for _, fp := range unmatched {
		fmt.Fprintf(w, "  %s\n", fp)
	}
}

// unmatchedAllowlistFingerprints returns fingerprints that equal no
// certificate in groups. Comparison ignores case, colons, and spaces,
// the same way Allowlist.Matches compares fingerprints. Duplicates
// (including the same digest written in different forms) are listed
// once, in input order, using the first spelling.
func unmatchedAllowlistFingerprints(fingerprints []string, groups ...[]*x509.Certificate) []string {
	if len(fingerprints) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	for _, group := range groups {
		for _, c := range group {
			if c == nil {
				continue
			}
			seen[certutil.GetHexSHA256Fingerprint(*c)] = struct{}{}
		}
	}
	var out []string
	listed := make(map[string]struct{})
	for _, fp := range fingerprints {
		key := allowlist.CanonicalFingerprint(fp)
		if key == "" {
			key = fp
		}
		if _, ok := seen[key]; ok {
			continue
		}
		if _, dup := listed[key]; dup {
			continue
		}
		listed[key] = struct{}{}
		out = append(out, fp)
	}
	return out
}

// finishAllowlist records kept and removed counts and the unmatched
// fingerprints. On a dry-run that is not count-only, it prints the plan.
// It returns true when the caller must not write.
func finishAllowlist(al allowlist.Allowlist, storeName, path string, kept, removed []*x509.Certificate, rawKeep, extras []string, details []dryRunDetail) bool {
	unmatched := unmatchedAllowlistFingerprints(al.Fingerprints, kept, removed)
	blocked, blockedSources := AllowlistedButBlocked(al, removed)
	recordAllowlistStats(len(kept), len(removed), unmatched, blocked, blockedSources)
	if !DryRun() {
		return false
	}
	if !AllowlistCountOnly() {
		reportAllowlistDryRun(storeName, path, kept, removed, rawKeep, extras, details, unmatched, blocked, blockedSources, al)
	}
	return true
}

// SetDryRunOutput sets the writer used for dry-run plans. Pass nil to reset
// to os.Stdout. Intended for tests.
func SetDryRunOutput(w io.Writer) {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	if w == nil {
		dryRunOut = os.Stdout
		return
	}
	dryRunOut = w
}

func dryRunWriter() io.Writer {
	dryRunMu.Lock()
	defer dryRunMu.Unlock()
	if dryRunOut == nil {
		return os.Stdout
	}
	return dryRunOut
}

// formatCertLine returns a single-line cert description for dry-run plans.
func formatCertLine(c *x509.Certificate) string {
	if c == nil {
		return "(nil certificate)"
	}
	return fmt.Sprintf("%s (SHA256 %s)",
		certutil.StringifyPKIXName(c.Subject),
		certutil.GetHexSHA256Fingerprint(*c))
}

// reportDryRun prints a dry-run plan for a mutating store operation.
func reportDryRun(op, storeName, path string, details ...string) {
	w := dryRunWriter()
	if path != "" {
		fmt.Fprintf(w, "dry-run: would %s %s at %s\n", op, storeName, path)
	} else {
		fmt.Fprintf(w, "dry-run: would %s %s\n", op, storeName)
	}
	for _, d := range details {
		fmt.Fprintf(w, "  %s\n", d)
	}
}

func reportDryRunCerts(prefix string, certs []*x509.Certificate) []string {
	out := make([]string, 0, len(certs))
	for i := range certs {
		out = append(out, fmt.Sprintf("%s %s", prefix, formatCertLine(certs[i])))
	}
	return out
}

// reportAllowlistDryRun prints an allowlist Remove dry-run plan, including
// the closing "no changes made" line and the kept/removed summary.
// kept and removed are certificates. rawKeep lines are already formatted
// ("unparsable PEM block (N bytes)", plus "in <path>" when a path is known)
// and are not counted. extras are operational lines and are always printed.
// details are per-certificate lines and are printed only when verbose is on.
// unmatched fingerprints are listed only when verbose is on, after those
// details and before the closing lines, and are omitted when empty so
// the summary stays last. The unmatched count is always in the summary
// when it is greater than zero. Kept is omitted when there is nothing
// to list.
func reportAllowlistDryRun(storeName, path string, kept, removed []*x509.Certificate, rawKeep, extras []string, details []dryRunDetail, unmatched []string, blocked int, blockedSources []string, al allowlist.Allowlist) {
	w := dryRunWriter()
	if AllowlistFormat() == AllowlistFormatJSON {
		writeAllowlistDryRunJSON(w, storeName, path, kept, removed, rawKeep, extras, unmatched, blocked, blockedSources, al)
		return
	}
	if path != "" {
		fmt.Fprintf(w, "dry-run: would remove certificates from %s at %s\n", storeName, path)
	} else {
		fmt.Fprintf(w, "dry-run: would remove certificates from %s\n", storeName)
	}
	for _, line := range extras {
		fmt.Fprintf(w, "  %s\n", line)
	}
	writeKeptBlock(w, kept, rawKeep)
	if DryRunVerbose() {
		for _, line := range withRemoveReasons(sortDryRunDetails(details), al) {
			fmt.Fprintf(w, "  %s\n", line)
		}
		WriteUnmatchedAllowlist(w, unmatched)
	}
	fmt.Fprintln(w, "dry-run: no changes made")
	fmt.Fprintln(w, AllowlistDryRunSummaryLine(len(kept), len(removed), len(unmatched), blocked, blockedSources))
}

// writeKeptBlock prints the Kept section: certificates as an aligned
// SUBJECT/SHA256 table sorted like list (case-insensitive subject, then
// SHA-256), then unparsable PEM keep lines in the given order.
func writeKeptBlock(w io.Writer, kept []*x509.Certificate, rawKeep []string) {
	if len(kept) == 0 && len(rawKeep) == 0 {
		return
	}
	fmt.Fprintln(w, "Kept:")
	if len(kept) > 0 {
		fmt.Fprint(w, FormatKeptTable(kept))
	}
	for _, line := range rawKeep {
		fmt.Fprintf(w, "  %s\n", line)
	}
}

// FormatKeptTable is the aligned SUBJECT/SHA256 table used under Kept:
// in an allowlist dry-run plan. Certificates are sorted with certutil.Sort.
func FormatKeptTable(kept []*x509.Certificate) string {
	certs := append([]*x509.Certificate(nil), kept...)
	certutil.Sort(certs)
	rows := make([][]string, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			rows = append(rows, []string{"(nil certificate)", ""})
			continue
		}
		rows = append(rows, []string{
			certutil.StringifyPKIXName(c.Subject),
			certutil.GetHexSHA256Fingerprint(*c),
		})
	}
	return alignColumns([]string{"SUBJECT", "SHA256"}, rows)
}

func sortDryRunDetails(details []dryRunDetail) []dryRunDetail {
	if len(details) < 2 {
		return details
	}
	out := append([]dryRunDetail(nil), details...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].cert, out[j].cert
		if a == nil && b == nil {
			return false
		}
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}
		return certutil.Less(a, b)
	})
	return out
}

func alignColumns(headers []string, rows [][]string) string {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i >= len(widths) {
				break
			}
			if n := utf8.RuneCountInString(cell); n > widths[i] {
				widths[i] = n
			}
		}
	}
	var b strings.Builder
	writeRow := func(cells []string) {
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			b.WriteString(cell)
			if i == len(cells)-1 || i >= len(widths) {
				continue
			}
			if pad := widths[i] - utf8.RuneCountInString(cell); pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		b.WriteByte('\n')
	}
	writeRow(headers)
	for _, row := range rows {
		writeRow(row)
	}
	return b.String()
}

func reportKeptRawPEM(entries []certutil.PEMEntry) []string {
	return reportKeptRawPEMIn("", entries)
}

func reportKeptRawPEMIn(path string, entries []certutil.PEMEntry) []string {
	lines := unparsablePEMLines(path, entries)
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = "keep " + line
	}
	return out
}

// unparsablePEMLines formats kept CERTIFICATE blocks that did not parse.
// path, when set, is appended as "in <path>".
func unparsablePEMLines(path string, entries []certutil.PEMEntry) []string {
	var out []string
	for _, e := range entries {
		if e.Cert != nil || len(e.Raw) == 0 {
			continue
		}
		line := fmt.Sprintf("unparsable PEM block (%d bytes)", len(e.Raw))
		if path != "" {
			line = fmt.Sprintf("%s in %s", line, path)
		}
		out = append(out, line)
	}
	return out
}

// listDirBasenames returns basenames of regular files under dir (non-recursive).
// Missing directories yield an empty list and no error.
func listDirBasenames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	return names, nil
}

func restoreFileDetails(src, dst string, names []string) []string {
	details := []string{
		fmt.Sprintf("source %s", src),
		fmt.Sprintf("destination %s", dst),
	}
	for _, name := range names {
		details = append(details, fmt.Sprintf("copy %s", filepath.Join(src, name)))
	}
	return details
}
