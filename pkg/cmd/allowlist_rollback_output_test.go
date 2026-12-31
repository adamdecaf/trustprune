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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/verify"
)

func TestAllowlistVerify_OutputReportsRollback(t *testing.T) {
	for _, mode := range []string{"text", "verbose", "json", "count", "json count"} {
		for _, result := range []string{"rolled back", "rollback failed"} {
			t.Run(mode+"/"+result, func(t *testing.T) {
				e := newVerifyEnv(t)
				store.SetAllowlistFormat("")
				store.SetAllowlistCountOnly(false)
				store.SetVerbose(false)
				orig := verifyRestore
				t.Cleanup(func() {
					store.SetAllowlistFormat("")
					store.SetAllowlistCountOnly(false)
					store.SetVerbose(false)
					verifyRestore = orig
				})
				switch mode {
				case "verbose":
					store.SetVerbose(true)
				case "json":
					store.SetAllowlistFormat(store.AllowlistFormatJSON)
				case "count":
					store.SetAllowlistCountOnly(true)
				case "json count":
					store.SetAllowlistFormat(store.AllowlistFormatJSON)
					store.SetAllowlistCountOnly(true)
				}
				failed := result == "rollback failed"
				if failed {
					verifyRestore = func(store.Saver, string) error { return errors.New("injected restore failure") }
				}

				original, err := certutil.FromFile(e.bundle)
				if err != nil {
					t.Fatal(err)
				}
				hosts, file := e.host, ""
				if mode == "json" {
					// Cover --verify-file as well as --verify-hosts.
					hosts, file = "", writeVerifyHostsFile(t, e.host)
				}
				out, stderr, err := e.run(t, hosts, file, true)
				if failed {
					if err == nil || errors.Is(err, ErrVerifyRolledBack) || !strings.Contains(err.Error(), "rollback failed") {
						t.Fatalf("err=%v stderr=%q", err, stderr)
					}
					if bytes.Equal(e.contents(t), e.before) {
						t.Fatal("store restored despite injected failure")
					}
				} else {
					if !errors.Is(err, ErrVerifyRolledBack) {
						t.Fatalf("err=%v stderr=%q", err, stderr)
					}
					if !bytes.Equal(e.contents(t), e.before) {
						t.Fatal("store was not restored")
					}
				}

				switch mode {
				case "text", "verbose":
					want := fmt.Sprintf("0 removed, %d kept (rolled back)\n", len(original))
					if failed {
						want = "rollback failed; restore the backup manually\n"
					}
					if out != want {
						t.Errorf("stdout=%q, want %q", out, want)
					}
				case "count":
					want := "0\n"
					if failed {
						want = ""
					}
					if out != want {
						t.Errorf("stdout=%q, want %q", out, want)
					}
				case "json", "json count":
					var got map[string]any
					if err := json.Unmarshal([]byte(out), &got); err != nil {
						t.Fatalf("stdout=%q: %v", out, err)
					}
					var want map[string]any
					if mode == "json count" {
						want = map[string]any{"count": float64(0), "rolled_back": true}
						if failed {
							want = map[string]any{"count": nil, "rolled_back": false, "rollback_failed": true}
						}
					} else {
						want = map[string]any{"dry_run": false, "removed": float64(0), "kept": float64(len(original)), "rolled_back": true}
						if failed {
							want = map[string]any{"dry_run": false, "removed": nil, "kept": nil, "rolled_back": false, "rollback_failed": true}
						}
					}
					if !reflect.DeepEqual(got, want) {
						t.Errorf("stdout=%q, want %v", out, want)
					}
				}
			})
		}
	}
}

func TestAllowlistVerify_SuccessfulOutputOrder(t *testing.T) {
	e := newVerifyEnv(t)
	keepAllRoots(t, e)
	out, stderr, err := e.run(t, e.host, "", true)
	if err != nil {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "4 removed, 2 kept") || lines[1] != "verified "+e.host {
		t.Errorf("unexpected stdout=%q", out)
	}

	// A run without verification still reports its removals.
	e = newVerifyEnv(t)
	out, stderr, err = e.run(t, "", "", true)
	if err != nil {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	if !strings.HasPrefix(out, "5 removed, ") || strings.Contains(out, "rolled back") {
		t.Errorf("stdout=%q", out)
	}
}

func writeVerifyHostsFile(t *testing.T, host string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hosts.txt")
	if err := os.WriteFile(path, []byte(host+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestAllowlistVerify_ReportsAfterVerification(t *testing.T) {
	e := newVerifyEnv(t)
	keepAllRoots(t, e)
	SetAllowlistBackup(true)
	SetAllowlistVerify(e.host, "")
	if err := PrepareAllowlistVerify("certifi", true); err != nil {
		t.Fatal(err)
	}
	var out lockedBuffer
	dialed := false
	SetVerifyDialContext(verify.Options{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = true
		if got := out.String(); got != "" {
			t.Errorf("result printed before verification: %q", got)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}})
	var err error
	stderr := captureStderr(t, func() {
		err = AllowlistForAppWithStore("certifi", e.bundle, e.alPath, allowlist.FetchOptions{}, &out)
	})
	if err != nil {
		t.Fatalf("err=%v stderr=%q", err, stderr)
	}
	if !dialed {
		t.Fatal("verification did not dial")
	}
	if !strings.Contains(out.String(), "verified "+e.host) {
		t.Errorf("stdout=%q", out.String())
	}
}
