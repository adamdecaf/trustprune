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

package store

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A cleanup that is still running in another process keeps its lock, so an
// old-looking removal marker is not recovered and the name is not reused
// while that cleanup can still remove sidecars. Once that process exits, the
// marker is recovered as before.
func TestJavaCleanupLock_RunningCleanupIsNotRecovered(t *testing.T) {
	if dir := os.Getenv("TRUSTPRUNE_TEST_HOLD_JAVA_LOCK"); dir != "" {
		unlock, err := lockJavaCleanup(dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer unlock()
		fmt.Println("locked")
		// Wait until the parent closes stdin.
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		os.Exit(0)
	}

	id := NewBackupIdentity("java", "/jdk/lib/security/cacerts")
	dir := t.TempDir()
	bck := filepath.Join(dir, "cacerts-1700000000.bck")
	marker := bck + javaRemovingSuffix
	sidecar := bck + backupManifestSidecarSuffix
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bck+backupManifestSidecarSuffix, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * javaRemovalStaleAfter)
	if err := os.Chtimes(marker, past, past); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestJavaCleanupLock_RunningCleanupIsNotRecovered$") //nolint:gosec // re-runs this test binary
	cmd.Env = append(os.Environ(), "TRUSTPRUNE_TEST_HOLD_JAVA_LOCK="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := stdout.Read(buf); err != nil || string(buf[:6]) != "locked" {
		t.Fatalf("helper did not take the lock: %q %v", buf, err)
	}

	done := make(chan error, 1)
	go func() { done <- removeOrphanSidecars(dir, id) }()
	select {
	case err := <-done:
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("recovery ran while another process held the cleanup lock: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("stale marker of a running cleanup was recovered: %v", err)
	}
	if _, err := os.Lstat(sidecar); err != nil {
		t.Fatalf("sidecar of a running cleanup was removed: %v", err)
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("recovery did not continue after the other process exited")
	}
	if javaBackupNameTaken(bck) {
		t.Fatal("stale marker not cleared after the cleanup process exited")
	}
}
