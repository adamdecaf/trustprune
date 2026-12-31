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

package cmd

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/verify"
)

// ErrVerifyUsage is a usage error in --verify-hosts or --verify-file. The CLI
// reports it as a usage error (exit 2).
type ErrVerifyUsage struct{ msg string }

func (e ErrVerifyUsage) Error() string { return e.msg }

// ErrVerifyRolledBack is returned when verification after allowlist found
// certificate failures and the store was restored from the backup taken
// before the change. The report is already printed. The CLI maps it to
// exit status 4.
var ErrVerifyRolledBack = errors.New("verification failed; store rolled back")

// VerifyHostsSupportedStores lists the stores allowlist --verify-hosts and
// --verify-file support.
const VerifyHostsSupportedStores = "the Linux platform store, certifi, openssl, ssl, java, and freebsd"

var (
	verifyHostsFlag string
	verifyFileFlag  string
	verifyHosts     []verify.Host
)

// SetAllowlistVerify sets --verify-hosts and --verify-file for the next
// allowlist run. Empty values turn verification off.
func SetAllowlistVerify(hosts, file string) {
	verifyHostsFlag, verifyFileFlag = strings.TrimSpace(hosts), strings.TrimSpace(file)
	verifyHosts = nil
}

func verifyRequested() bool { return verifyHostsFlag != "" || verifyFileFlag != "" }

// verifyDialContext, when set, replaces the dialer used for verification.
// Tests use it to stay offline.
var verifyDialContext = verify.Options{}.DialContext

// SetVerifyDialContext sets the dialer used for verification. Pass nil for
// the default. Intended for tests.
func SetVerifyDialContext(d verify.Options) { verifyDialContext = d.DialContext }

// rollbackRestorer is implemented by stores whose Restore honors --force
// (certifi, openssl, java). Automatic rollback uses RestoreRollback, which
// never honors --force: allowlist --force overrides the NSS backup check
// before the change, not the recorded-source check of a rollback. If a
// symlink was retargeted to another bundle while hosts were checked, the
// rollback is refused instead of writing the snapshot into that bundle.
type rollbackRestorer interface {
	RestoreRollback(where string) error
}

// restoreForRollback restores the backup at path into s without honoring
// --force when s supports it.
func restoreForRollback(s store.Saver, path string) error {
	if r, ok := s.(rollbackRestorer); ok {
		return r.RestoreRollback(path)
	}
	return s.Restore(path)
}

// verifyRestore restores the backup at path into s. Tests replace it to make
// a rollback fail.
var verifyRestore = restoreForRollback

// PrepareAllowlistVerify validates --verify-hosts and --verify-file before
// anything is read or written: verification needs --backup, the hosts and
// the file must parse, and the store must be one v1 supports. app is the
// --app name, or "" for the platform store.
func PrepareAllowlistVerify(app string, backup bool) error {
	verifyHosts = nil
	if !verifyRequested() {
		return nil
	}
	if !backup {
		return ErrVerifyUsage{"--verify-hosts and --verify-file require --backup, so a failed verification can be rolled back"}
	}
	if !verifyStoreSupported(app) {
		label := strings.ToLower(strings.TrimSpace(app))
		if label == "" {
			label = runtime.GOOS + " platform"
		}
		return ErrVerifyUsage{fmt.Sprintf("--verify-hosts and --verify-file do not support %s; v1 supports %s", label, VerifyHostsSupportedStores)}
	}
	var hosts []verify.Host
	if verifyHostsFlag != "" {
		h, err := verify.ParseHosts(verifyHostsFlag)
		if err != nil {
			return ErrVerifyUsage{"--verify-hosts: " + err.Error()}
		}
		hosts = append(hosts, h...)
	}
	if verifyFileFlag != "" {
		h, err := verify.LoadHostsFile(verifyFileFlag)
		if err != nil {
			return ErrVerifyUsage{"--verify-file: " + err.Error()}
		}
		hosts = append(hosts, h...)
	}
	verifyHosts = dedupVerifyHosts(hosts)
	return nil
}

func dedupVerifyHosts(hosts []verify.Host) []verify.Host {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]verify.Host, 0, len(hosts))
	for _, h := range hosts {
		key := strings.ToLower(h.Name) + ":" + h.Port
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	return out
}

// verifyStoreSupported reports whether allowlist verification supports the
// store app names, or the platform store when app is "".
func verifyStoreSupported(app string) bool {
	switch strings.ToLower(strings.TrimSpace(app)) {
	case "certifi", "openssl", "ssl", "java":
		return true
	case "":
		return runtime.GOOS == "linux" || runtime.GOOS == "freebsd"
	case "linux":
		return runtime.GOOS == "linux"
	case "freebsd":
		return runtime.GOOS == "freebsd"
	}
	return false
}

// verifyAfterAllowlist runs after allowlist finished. snapshot is the backup
// that holds the store as it was before the change. Under dry-run or
// --check it only reports how many hosts would be verified.
func verifyAfterAllowlist(s allowlistTarget, snapshot string, check bool, stdout io.Writer) error {
	if !verifyRequested() {
		return nil
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	// Keep machine-readable stdout (--format json, --count) parseable.
	if store.AllowlistFormat() == store.AllowlistFormatJSON || store.AllowlistCountOnly() {
		stdout = os.Stderr
	}
	if store.DryRun() || check {
		prefix := "dry-run: "
		if check {
			prefix = "check: "
		}
		fmt.Fprintf(stdout, "%swould verify %d hosts\n", prefix, len(verifyHosts))
		return nil
	}
	lister, ok := s.(store.Lister)
	if !ok {
		return errors.New("can't verify hosts: this store cannot be listed")
	}
	certs, err := lister.List(&store.ListOptions{Trusted: true})
	if err != nil {
		return fmt.Errorf("can't verify hosts: can't read the updated store: %w", err)
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	results := verify.Verify(context.Background(), verifyHosts, verify.Options{
		Roots:       pool,
		Timeout:     verify.DefaultTimeout,
		DialContext: verifyDialContext,
	})
	for _, r := range results {
		if r.Status == verify.Passed {
			fmt.Fprintf(stdout, "verified %s\n", r.Host)
		}
	}
	if net := verify.NetworkFailures(results); len(net) > 0 {
		fmt.Fprintf(os.Stderr, "WARNING: could not check %d host(s), not counted as verification failures: %s\n", len(net), joinVerifyHosts(net))
		for _, r := range results {
			if r.Status == verify.NetworkFailure {
				fmt.Fprintf(os.Stderr, "WARNING: %s: %v\n", r.Host, r.Err)
			}
		}
	}
	failed := verify.CertFailures(results)
	if len(failed) == 0 {
		return nil
	}
	fmt.Fprintf(os.Stderr, "ERROR: verification failed for %d host(s) with the updated store: %s\n", len(failed), joinVerifyHosts(failed))
	for _, r := range results {
		if r.Status == verify.CertFailure {
			fmt.Fprintf(os.Stderr, "ERROR: %s: %v\n", r.Host, r.Err)
		}
	}
	if snapshot == "" {
		return &rollbackFailedError{errors.New("can't roll back: the backup taken before the change is not known; restore it manually with trustprune restore")}
	}
	if err := verifyRestore(s, snapshot); err != nil {
		return &rollbackFailedError{fmt.Errorf("verification failed and the rollback failed: %w; restore %s manually with trustprune restore --backup %s", err, snapshot, snapshot)}
	}
	fmt.Fprintf(os.Stderr, "Rolled back to %s\n", snapshot)
	return ErrVerifyRolledBack
}

func joinVerifyHosts(hosts []verify.Host) string {
	parts := make([]string, len(hosts))
	for i, h := range hosts {
		parts[i] = h.String()
	}
	return strings.Join(parts, ", ")
}

// verifyAfterCheck reports the verification a real run would do after a
// --check plan. checkErr is the plan's result, kept unless the plan itself
// failed.
func verifyAfterCheck(s allowlistTarget, stdout io.Writer, checkErr error) error {
	if !verifyRequested() || (checkErr != nil && !errors.Is(checkErr, ErrChangesPending)) {
		return checkErr
	}
	if err := verifyAfterAllowlist(s, "", true, stdout); err != nil {
		return err
	}
	return checkErr
}
