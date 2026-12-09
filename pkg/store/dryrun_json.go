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

package store

import (
	"crypto/x509"
	"encoding/json"
	"io"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// jsonAllowlistCert is one certificate in an allowlist --format json plan.
type jsonAllowlistCert struct {
	SHA256     string   `json:"sha256"`
	Subject    string   `json:"subject"`
	Reason     string   `json:"reason,omitempty"`
	Blocklists []string `json:"blocklists,omitempty"`
	// Policies are the key policies (p256-ca, rsa2048-ca) that are
	// enabled and apply to this certificate. They are separate from the
	// built-in blocklists above.
	Policies []string `json:"policies,omitempty"`
}

// jsonAllowlistPlan is the document written by allowlist --dry-run --format json.
type jsonAllowlistPlan struct {
	Store          string              `json:"store"`
	Path           string              `json:"path,omitempty"`
	DryRun         bool                `json:"dry_run"`
	Kept           []jsonAllowlistCert `json:"kept"`
	Removed        []jsonAllowlistCert `json:"removed"`
	Blocked        []jsonAllowlistCert `json:"blocked,omitempty"`
	Unmatched      []string            `json:"unmatched,omitempty"`
	UnparsableKept []string            `json:"unparsable_kept,omitempty"`
	Extras         []string            `json:"extras,omitempty"`
	BlockedSources []string            `json:"blocked_sources,omitempty"`
	// BlockedCounts is how many allowlisted certificates each source
	// blocked. A certificate blocked by several sources counts under each.
	BlockedCounts map[string]int `json:"blocked_counts,omitempty"`
}

// jsonAllowlistResult is the document written by a real allowlist --format json run.
type jsonAllowlistResult struct {
	DryRun         bool     `json:"dry_run"`
	Removed        int      `json:"removed"`
	Kept           int      `json:"kept"`
	Unmatched      []string `json:"unmatched,omitempty"`
	Blocked        int      `json:"blocked,omitempty"`
	BlockedSources []string `json:"blocked_sources,omitempty"`
	// BlockedCounts is how many allowlisted certificates each source
	// blocked. A certificate blocked by several sources counts under each.
	BlockedCounts map[string]int `json:"blocked_counts,omitempty"`
}

// jsonAllowlistCount is the document written by allowlist --count --format json.
type jsonAllowlistCount struct {
	Count int `json:"count"`
}

func writeAllowlistDryRunJSON(w io.Writer, storeName, path string, kept, removed []*x509.Certificate, rawKeep, extras, unmatched []string, blocked int, blockedSources []SourceHit, al allowlist.Allowlist) {
	_ = blocked // counts are implied by the blocked array; kept for call-site symmetry
	plan := jsonAllowlistPlan{
		Store:          storeName,
		Path:           path,
		DryRun:         true,
		Kept:           jsonAllowlistCerts(kept, al, false),
		Removed:        jsonAllowlistCerts(removed, al, true),
		Blocked:        jsonBlockedCerts(removed, al),
		Unmatched:      append([]string(nil), unmatched...),
		UnparsableKept: append([]string(nil), rawKeep...),
		Extras:         append([]string(nil), extras...),
		BlockedSources: SourceNames(blockedSources),
		BlockedCounts:  sourceCounts(blockedSources),
	}
	if len(plan.Unmatched) == 0 {
		plan.Unmatched = nil
	}
	if len(plan.UnparsableKept) == 0 {
		plan.UnparsableKept = nil
	}
	if len(plan.Extras) == 0 {
		plan.Extras = nil
	}
	if len(plan.BlockedSources) == 0 {
		plan.BlockedSources = nil
	}
	_ = encodeJSON(w, plan)
}

func jsonAllowlistCerts(certs []*x509.Certificate, al allowlist.Allowlist, withReason bool) []jsonAllowlistCert {
	sorted := append([]*x509.Certificate(nil), certs...)
	certutil.Sort(sorted)
	out := make([]jsonAllowlistCert, 0, len(sorted))
	for _, c := range sorted {
		if c == nil {
			continue
		}
		row := jsonAllowlistCert{
			SHA256:  certutil.GetHexSHA256Fingerprint(*c),
			Subject: certutil.StringifyPKIXName(c.Subject),
		}
		if withReason {
			if parts := RemoveReasons(c, al); len(parts) > 0 {
				row.Reason = allowlist.JoinLabels(parts)
			}
			if ids := allowlist.BlocklistIDs(c); len(ids) > 0 {
				row.Blocklists = ids
			}
			if policies := keyPolicies(c, al); len(policies) > 0 {
				row.Policies = policies
			}
		}
		out = append(out, row)
	}
	return out
}

func jsonBlockedCerts(removed []*x509.Certificate, al allowlist.Allowlist) []jsonAllowlistCert {
	var blocked []*x509.Certificate
	for _, c := range removed {
		if c == nil || !al.Named(c) {
			continue
		}
		isBlocked := false
		if denied, _ := allowlist.Denied(c); denied {
			isBlocked = true
		}
		if len(allowlist.BlocklistIDs(c)) > 0 {
			isBlocked = true
		}
		if al.Strict() && certutil.HasECDSAP256CAKey(c) {
			isBlocked = true
		}
		if al.StrictKeys() && certutil.HasRSA2048CAKey(c) {
			isBlocked = true
		}
		if isBlocked {
			blocked = append(blocked, c)
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	return jsonAllowlistCerts(blocked, al, true)
}

// WriteAllowlistCountJSON writes {"count": N} for allowlist --count --format json.
func WriteAllowlistCountJSON(w io.Writer, n int) error {
	return encodeJSON(w, jsonAllowlistCount{Count: n})
}

// WriteAllowlistResultJSON writes the real-run allowlist --format json summary.
func WriteAllowlistResultJSON(w io.Writer) error {
	doc := jsonAllowlistResult{DryRun: false}
	if stats, ok := LastAllowlistStats(); ok {
		doc.Removed = stats.Removed
		doc.Kept = stats.Kept
		if len(stats.Unmatched) > 0 {
			doc.Unmatched = append([]string(nil), stats.Unmatched...)
		}
		if stats.Blocked > 0 {
			doc.Blocked = stats.Blocked
			doc.BlockedSources = SourceNames(stats.BlockedSources)
			doc.BlockedCounts = sourceCounts(stats.BlockedSources)
		}
	}
	return encodeJSON(w, doc)
}

func sourceCounts(hits []SourceHit) map[string]int {
	if len(hits) == 0 {
		return nil
	}
	out := make(map[string]int, len(hits))
	for _, h := range hits {
		out[h.Source] = h.Count
	}
	return out
}

func encodeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
