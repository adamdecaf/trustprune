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
	"bytes"
	"crypto/x509"

	"encoding/pem"
	"errors"
	"github.com/adamdecaf/trustprune/pkg/certutil"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func javaTestCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", name)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// buildJavaKeystore writes a keystore holding certs under aliases, in the
// given format, with keytool when it is installed and otherwise with the
// in-process encoder.
func buildJavaKeystore(t *testing.T, format string, password string, aliases []string, certs []*x509.Certificate) []byte {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "cacerts")
	if kt, err := exec.LookPath("keytool"); err == nil {
		for i := range certs {
			pemPath := filepath.Join(dir, aliases[i]+".pem")
			if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[i].Raw}), 0o644); err != nil {
				t.Fatal(err)
			}
			args := []string{"-importcert", "-noprompt", "-keystore", out, "-storetype", format, "-storepass", password, "-alias", aliases[i], "-file", pemPath}
			if b, err := exec.Command(kt, args...).CombinedOutput(); err != nil { //nolint:gosec // test keystore
				t.Fatalf("keytool: %v: %s", err, b)
			}
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	k := &parsedKeystore{format: keystoreJKS, version: 2}
	if format == "PKCS12" {
		k.format = keystorePKCS12
	}
	for i := range certs {
		k.entries = append(k.entries, keystoreEntry{alias: aliases[i], cert: certs[i], when: time.Now()})
		if k.format == keystoreJKS {
			k.order = append(k.order, jksSlot{idx: i})
		}
	}
	data, err := k.encode(password)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeJavaRootFile(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func javaAliases(t *testing.T, data []byte, password string) []string {
	t.Helper()
	k, err := parseKeystore(data, password)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range k.entries {
		out = append(out, e.alias)
	}
	sort.Strings(out)
	return out
}

func openJavaRoot(t *testing.T, root, override string) offlineJavaStore {
	t.Helper()
	s, err := ForAppInRootStore("java", root, override)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = CloseOfflineRoot(s) })
	js, ok := s.(offlineJavaStore)
	if !ok {
		t.Fatalf("got %T, want offlineJavaStore", s)
	}
	return js
}

func TestOfflineJava_DiscoverAndRoundTrip(t *testing.T) {
	local := javaTestCert(t, "localcert.pem")
	example := javaTestCert(t, "example.crt")
	for _, format := range []string{"JKS", "PKCS12"} {
		for _, layout := range []string{"etc/ssl/certs/java/cacerts", "usr/lib/jvm/java-21/lib/security/cacerts", "usr/lib/jvm/java-8/jre/lib/security/cacerts"} {
			t.Run(format+"/"+layout, func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				t.Setenv(javaStorePassEnv, "")
				root := t.TempDir()
				ks := buildJavaKeystore(t, format, "changeit", []string{"local", "example"}, []*x509.Certificate{local, example})
				writeJavaRootFile(t, root, layout, ks)
				s, err := ForAppInRoot("java", root)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = CloseOfflineRoot(s) }()
				js := s.(offlineJavaStore)
				if want := filepath.Join(root, filepath.FromSlash(layout)); js.root.abs(js.path) != want {
					t.Fatalf("discovered %s, want %s", js.root.abs(js.path), want)
				}
				certs, err := js.List(nil)
				if err != nil || len(certs) != 2 {
					t.Fatalf("list: %d certs, err %v", len(certs), err)
				}
				if got := javaAliases(t, ks, "changeit"); strings.Join(got, ",") != "example,local" {
					t.Fatalf("aliases %v", got)
				}

				// backup, then add, then restore brings the original bytes back
				if err := js.Backup(); err != nil {
					t.Fatal(err)
				}
				bk, err := js.GetLatestBackup()
				if err != nil || bk == "" {
					t.Fatalf("latest backup %q: %v", bk, err)
				}
				if !strings.Contains(filepath.ToSlash(bk), "/roots/") || !strings.HasSuffix(filepath.ToSlash(bk), "/java/") && !strings.Contains(filepath.ToSlash(bk), "/java/") {
					t.Fatalf("backup %s not under roots/<id>/java", bk)
				}
				saved, err := os.ReadFile(filepath.Join(bk, javaBackupFilename))
				if err != nil || !bytes.Equal(saved, ks) {
					t.Fatalf("backup copy differs: %v", err)
				}
				if err := js.Add([]*x509.Certificate{example}); err != nil { // already present
					t.Fatal(err)
				}
				after, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(layout)))
				if !bytes.Equal(after, ks) {
					t.Fatal("adding a present certificate rewrote the keystore")
				}

				// allowlist keeping only local
				al := allowlistOf(certutil.GetHexSHA256Fingerprint(*local))
				if err := js.Remove(al); err != nil {
					t.Fatal(err)
				}
				after, _ = os.ReadFile(filepath.Join(root, filepath.FromSlash(layout)))
				if got := javaAliases(t, after, "changeit"); strings.Join(got, ",") != "local" {
					t.Fatalf("after allowlist aliases %v", got)
				}
				if k, err := parseKeystore(after, "changeit"); err != nil || k.format != js0Format(format) {
					t.Fatalf("format changed: %v", err)
				}
				if err := js.Restore(""); err != nil {
					t.Fatal(err)
				}
				after, _ = os.ReadFile(filepath.Join(root, filepath.FromSlash(layout)))
				if !bytes.Equal(after, ks) {
					t.Fatal("restore did not bring back the backup bytes")
				}
			})
		}
	}
}

func js0Format(format string) keystoreFormat {
	if format == "PKCS12" {
		return keystorePKCS12
	}
	return keystoreJKS
}

func TestOfflineJava_AddOverridePasswordAndDryRun(t *testing.T) {
	local := javaTestCert(t, "localcert.pem")
	example := javaTestCert(t, "example.crt")
	added := javaTestCert(t, "example.crt")
	lots, err := os.ReadFile(filepath.Join("..", "..", "testdata", "lots.crt"))
	if err != nil {
		t.Fatal(err)
	}
	for rest := lots; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			t.Fatal("no usable certificate in lots.crt")
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil && !c.Equal(local) {
			added = c
			break
		}
	}
	for _, format := range []string{"JKS", "PKCS12"} {
		t.Run(format, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv(javaStorePassEnv, "s3cret")
			root := t.TempDir()
			ks := buildJavaKeystore(t, format, "s3cret", []string{"local"}, []*x509.Certificate{local})
			writeJavaRootFile(t, root, "opt/custom/cacerts", ks)
			writeJavaRootFile(t, root, "etc/ssl/certs/java/cacerts", buildJavaKeystore(t, format, "s3cret", []string{"example"}, []*x509.Certificate{example}))

			// guest path and host path overrides select the custom keystore
			for _, override := range []string{"/opt/custom/cacerts", "opt/custom/cacerts", filepath.Join(root, "opt", "custom", "cacerts")} {
				js := openJavaRoot(t, root, override)
				certs, err := js.List(nil)
				if err != nil || len(certs) != 1 || !certs[0].Equal(local) {
					t.Fatalf("override %s: %d certs, err %v", override, len(certs), err)
				}
			}
			// discovery prefers the Debian location
			js := openJavaRoot(t, root, "")
			if certs, err := js.List(nil); err != nil || len(certs) != 1 || !certs[0].Equal(example) {
				t.Fatalf("discovery: %d certs, err %v", len(certs), err)
			}

			custom := openJavaRoot(t, root, "/opt/custom/cacerts")
			SetDryRun(true)
			err := custom.Add([]*x509.Certificate{added})
			SetDryRun(false)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(root, "opt", "custom", "cacerts")
			if after, _ := os.ReadFile(file); !bytes.Equal(after, ks) {
				t.Fatal("dry-run add changed the keystore")
			}
			if err := custom.Add([]*x509.Certificate{added}); err != nil {
				t.Fatal(err)
			}
			after, _ := os.ReadFile(file)
			if got := javaAliases(t, after, "s3cret"); len(got) != 2 {
				t.Fatalf("after add aliases %v", got)
			}
			if k, err := parseKeystore(after, "s3cret"); err != nil || k.format != js0Format(format) {
				t.Fatalf("format or password changed: %v", err)
			}
			if _, err := parseKeystore(after, "changeit"); err == nil {
				t.Fatal("keystore no longer uses its custom password")
			}
			if kt, err := exec.LookPath("keytool"); err == nil {
				// keytool exits 1 when it counts an entry it cannot look up,
				// so check the exit code as well as the count.
				b, err := exec.Command(kt, "-list", "-keystore", file, "-storepass", "s3cret").CombinedOutput() //nolint:gosec // test keystore
				if err != nil || !strings.Contains(string(b), "contains 2 entries") {
					t.Fatalf("keytool -list: %v: %s", err, b)
				}
				b, err = exec.Command(kt, "-list", "-keystore", file, "-storepass", "s3cret", "-alias", "Entrust.net_Certification_Authority_(2048)").CombinedOutput() //nolint:gosec // test keystore
				if err != nil {
					t.Fatalf("keytool -list -alias: %v: %s", err, b)
				}
			}

			// wrong password is an error, and nothing is written
			t.Setenv(javaStorePassEnv, "wrong")
			if _, err := custom.List(nil); err == nil {
				t.Fatal("wrong password accepted")
			}
			if err := custom.Add([]*x509.Certificate{example}); err == nil {
				t.Fatal("add with wrong password succeeded")
			}
			if again, _ := os.ReadFile(file); !bytes.Equal(again, after) {
				t.Fatal("failed add changed the keystore")
			}
		})
	}
}

func TestOfflineJava_SymlinkEscapeAndHostIsolation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	local := javaTestCert(t, "localcert.pem")
	t.Setenv("HOME", t.TempDir())
	t.Setenv(javaStorePassEnv, "")
	outside := t.TempDir()
	hostKS := buildJavaKeystore(t, "JKS", "changeit", []string{"local"}, []*x509.Certificate{local})
	hostFile := filepath.Join(outside, "cacerts")
	if err := os.WriteFile(hostFile, hostKS, 0o644); err != nil {
		t.Fatal(err)
	}
	// host JAVA_HOME pointing outside the root is never consulted
	hostHome := filepath.Join(outside, "jdk")
	if err := os.MkdirAll(filepath.Join(hostHome, "lib", "security"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostHome, "lib", "security", "cacerts"), hostKS, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JAVA_HOME", hostHome)

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "ssl", "certs", "java"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(filepath.Join(root, "etc", "ssl", "certs", "java"), hostFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, filepath.Join(root, "etc", "ssl", "certs", "java", "cacerts")); err != nil {
		t.Fatal(err)
	}
	if _, err := ForAppInRoot("java", root); err == nil {
		t.Fatal("escaping cacerts symlink accepted")
	}
	for _, override := range []string{"/etc/ssl/certs/java/cacerts", hostFile, "../../../../../../" + strings.TrimPrefix(filepath.ToSlash(hostFile), "/")} {
		if s, err := ForAppInRootStore("java", root, override); err == nil {
			_ = CloseOfflineRoot(s)
			t.Fatalf("override %s accepted", override)
		} else if override != hostFile && !errors.Is(err, ErrRootEscape) && !strings.Contains(err.Error(), "escape") {
			t.Logf("override %s error: %v", override, err)
		}
	}
	// a host path override outside the root is treated as a guest path and
	// cannot reach the host file
	if after, _ := os.ReadFile(hostFile); !bytes.Equal(after, hostKS) {
		t.Fatal("host keystore changed")
	}

	// a root without Java reports not found instead of using host JAVA_HOME
	empty := t.TempDir()
	if _, err := ForAppInRoot("java", empty); err == nil || !strings.Contains(err.Error(), "java") {
		t.Fatalf("empty root: %v", err)
	}
	if s, err := ForAppInRootStore("openssl", empty, "/x"); err == nil {
		_ = CloseOfflineRoot(s)
		t.Fatal("--store override accepted for openssl")
	}
}
