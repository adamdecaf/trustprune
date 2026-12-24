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
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func loadTestBundlePEM(t *testing.T) []byte {
	t.Helper()
	bs, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func writeFileInRoot(t *testing.T, root, guestPath string, data []byte) string {
	t.Helper()
	rel := strings.TrimPrefix(guestPath, "/")
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestValidateRoot(t *testing.T) {
	if _, err := ValidateRoot(""); err == nil {
		t.Fatal("empty root should fail")
	}
	if _, err := ValidateRoot("   "); err == nil {
		t.Fatal("whitespace root should fail")
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := ValidateRoot(missing); err == nil {
		t.Fatal("missing root should fail")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRoot(f); err == nil {
		t.Fatal("regular file root should fail")
	}
	dir := t.TempDir()
	got, err := ValidateRoot(dir)
	if err != nil {
		t.Fatalf("valid dir: %v", err)
	}
	want, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Clean(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestResolveInRoot_RegularAndSymlinks(t *testing.T) {
	root := t.TempDir()
	bundle := writeFileInRoot(t, root, "/etc/pki/tls/certs/ca-bundle.crt", []byte("bundle"))

	got, err := ResolveInRoot(root, "/etc/pki/tls/certs/ca-bundle.crt")
	if err != nil {
		t.Fatalf("regular file: %v", err)
	}
	wantCanon, err := filepath.EvalSymlinks(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if got != wantCanon {
		t.Fatalf("got %q, want %q", got, wantCanon)
	}

	if _, err := ResolveInRoot(root, "/etc/does-not-exist"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: err=%v, want os.ErrNotExist", err)
	}
	if _, err := ResolveInRoot(root, "/../../etc/passwd"); !errors.Is(err, ErrRootEscape) {
		t.Fatalf("direct escape: err=%v, want ErrRootEscape", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Absolute symlink inside the offline root must resolve inside root,
	// never to the host filesystem.
	absLink := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
	if err := os.MkdirAll(filepath.Dir(absLink), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/pki/tls/certs/ca-bundle.crt", absLink); err != nil {
		t.Skipf("symlink: %v", err)
	}
	got, err = ResolveInRoot(root, "/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		t.Fatalf("absolute symlink inside root: %v", err)
	}
	if got != wantCanon {
		t.Fatalf("absolute symlink got %q, want %q", got, wantCanon)
	}

	// Relative symlink staying inside root.
	relLink := filepath.Join(root, "etc", "ssl", "certs", "rel-bundle.crt")
	if err := os.Symlink("../../../etc/pki/tls/certs/ca-bundle.crt", relLink); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveInRoot(root, "/etc/ssl/certs/rel-bundle.crt")
	if err != nil {
		t.Fatalf("relative symlink inside root: %v", err)
	}
	if got != wantCanon {
		t.Fatalf("relative symlink got %q, want %q", got, wantCanon)
	}

	// Relative symlink escaping root must be refused.
	escapeLink := filepath.Join(root, "etc", "ssl", "certs", "escape.crt")
	if err := os.Symlink("../../../../etc/passwd", escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveInRoot(root, "/etc/ssl/certs/escape.crt"); !errors.Is(err, ErrRootEscape) {
		t.Fatalf("escaping symlink: err=%v, want ErrRootEscape", err)
	}

	// Symlink loop must be refused.
	loopA := filepath.Join(root, "etc", "loopA")
	loopB := filepath.Join(root, "etc", "loopB")
	if err := os.Symlink("/etc/loopB", loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/loopA", loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveInRoot(root, "/etc/loopA"); err == nil || !strings.Contains(err.Error(), "too many symlink hops") {
		t.Fatalf("symlink loop: err=%v, want too many symlink hops", err)
	}

	// Broken symlink returns ErrNotExist.
	broken := filepath.Join(root, "etc", "broken")
	if err := os.Symlink("/etc/missing-target", broken); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveInRoot(root, "/etc/broken"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("broken symlink: err=%v, want os.ErrNotExist", err)
	}
}

func TestPlatformInRoot_DistroLayouts(t *testing.T) {
	pem := loadTestBundlePEM(t)

	t.Run("debian-alpine", func(t *testing.T) {
		root := t.TempDir()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		SetDryRun(false)

		writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
		writeFileInRoot(t, root, "/usr/share/ca-certificates/example.crt", pem)

		s, err := PlatformInRoot(root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatalf("PlatformInRoot: %v", err)
		}
		certs, err := s.List(&ListOptions{Trusted: true})
		if err != nil || len(certs) != 1 {
			t.Fatalf("List: len=%d err=%v", len(certs), err)
		}
		if info := s.GetInfo(); info == nil || !strings.Contains(info.Path, "ca-certificates.crt") {
			t.Fatalf("GetInfo: %+v", info)
		}
		created, err := BackupWithPath(s)
		if err != nil || created == "" {
			t.Fatalf("BackupWithPath: created=%q err=%v", created, err)
		}
		if _, err := os.Stat(filepath.Join(created, "example.crt")); err != nil {
			t.Fatalf("mirrored cert missing in backup: %v", err)
		}
		// This root has no /etc/ca-certificates.conf, so rebuilding the
		// bundle would drop the certificate it holds. Restore refuses
		// instead of reporting success with an empty bundle.
		if err := s.Restore(""); err == nil || !strings.Contains(err.Error(), "/etc/ca-certificates.conf") {
			t.Fatalf("Restore: %v, want refusal naming /etc/ca-certificates.conf", err)
		}
		if certs, err := s.List(&ListOptions{Trusted: true}); err != nil || len(certs) != 1 {
			t.Fatalf("List after refused restore: len=%d err=%v", len(certs), err)
		}
	})

	t.Run("fedora-rhel-with-compat-symlink", func(t *testing.T) {
		root := t.TempDir()
		writeFileInRoot(t, root, "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", pem)
		writeFileInRoot(t, root, "/etc/pki/ca-trust/source/anchors/example.pem", pem)
		if runtime.GOOS != "windows" {
			compat := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
			if err := os.MkdirAll(filepath.Dir(compat), 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.Symlink("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", compat)
		}
		s, err := PlatformInRoot(root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatalf("PlatformInRoot: %v", err)
		}
		if info := s.GetInfo(); info == nil || !strings.Contains(info.Path, "tls-ca-bundle.pem") {
			t.Fatalf("expected Fedora bundle to win over compat symlink, got %+v", info)
		}
		certs, err := s.List(&ListOptions{Trusted: true})
		if err != nil || len(certs) != 1 {
			t.Fatalf("List: len=%d err=%v", len(certs), err)
		}
	})

	t.Run("minimal-bundle-only", func(t *testing.T) {
		root := t.TempDir()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		SetDryRun(false)

		writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
		s, err := PlatformInRoot(root)
		closeOfflineAfter(t, s)
		if err != nil {
			t.Fatalf("PlatformInRoot: %v", err)
		}
		created, err := BackupWithPath(s)
		if err != nil || created == "" {
			t.Fatalf("BackupWithPath: created=%q err=%v", created, err)
		}
		if _, err := os.Stat(filepath.Join(created, "ca-certificates.crt")); err != nil {
			t.Fatalf("copied bundle missing in backup: %v", err)
		}
	})

	t.Run("empty-root-never-falls-back-to-host", func(t *testing.T) {
		root := t.TempDir()
		if _, err := PlatformInRoot(root); !errors.Is(err, ErrStoreNotFound) {
			t.Fatalf("empty root: err=%v, want ErrStoreNotFound", err)
		}
	})

	t.Run("escaping-symlink-refused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need extra privileges on Windows")
		}
		root := t.TempDir()
		link := filepath.Join(root, "etc", "ssl", "certs", "ca-certificates.crt")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../../../etc/passwd", link); err != nil {
			t.Skipf("symlink: %v", err)
		}
		if _, err := PlatformInRoot(root); !errors.Is(err, ErrRootEscape) {
			t.Fatalf("escaping symlink: err=%v, want ErrRootEscape", err)
		}
	})
}

func TestForAppInRoot(t *testing.T) {
	pem := loadTestBundlePEM(t)
	root := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDryRun(false)

	// Host SSL_CERT_FILE pointing elsewhere must be ignored by --root.
	hostFile := filepath.Join(t.TempDir(), "host.pem")
	if err := os.WriteFile(hostFile, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", hostFile)

	writeFileInRoot(t, root, "/etc/ssl/certs/ca-certificates.crt", pem)
	writeFileInRoot(t, root, "/usr/lib/python3/dist-packages/certifi/cacert.pem", pem)

	for _, app := range []string{"openssl", "certifi"} {
		t.Run(app, func(t *testing.T) {
			s, err := ForAppInRoot(app, root)
			closeOfflineAfter(t, s)
			if err != nil {
				t.Fatalf("ForAppInRoot(%s): %v", app, err)
			}
			certs, err := s.List(&ListOptions{Trusted: true})
			if err != nil || len(certs) != 1 {
				t.Fatalf("List(%s): len=%d err=%v", app, len(certs), err)
			}
			created, err := BackupWithPath(s)
			if err != nil || created == "" {
				t.Fatalf("Backup(%s): created=%q err=%v", app, created, err)
			}
			err = s.Restore("")
			if app == "certifi" && !errors.Is(err, errRootWriteNotSupported) {
				t.Fatalf("Restore(%s): err=%v, want errRootWriteNotSupported", app, err)
			}
			if app != "certifi" && err != nil {
				t.Fatalf("Restore(%s): %v", app, err)
			}
		})
	}

	if _, err := ForAppInRoot("firefox", root); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("firefox in root: err=%v, want not supported", err)
	}
	if _, err := ForAppInRoot("notanapp", root); err == nil || !strings.Contains(err.Error(), "unknown app") {
		t.Fatalf("unknown app in root: err=%v, want unknown app", err)
	}
}

// closeOfflineAfter releases the offline root handle held by s when the test
// ends, so open directory handles never block temporary directory removal.
func closeOfflineAfter(t *testing.T, s Store) {
	t.Helper()
	if s != nil {
		t.Cleanup(func() { _ = CloseOfflineRoot(s) })
	}
}
