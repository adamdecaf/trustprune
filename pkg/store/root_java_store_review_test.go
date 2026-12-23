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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func selfSignedCN(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// jksWithPrivateKeyAlias returns a JKS keystore holding cert under alias
// "local" and a private-key entry named keyAlias, built without keytool.
func jksWithPrivateKeyAlias(t *testing.T, cert *x509.Certificate, keyAlias string) []byte {
	t.Helper()
	k := &parsedKeystore{format: keystoreJKS, version: 2}
	k.entries = append(k.entries, keystoreEntry{alias: "local", cert: cert, when: time.Now()})
	k.order = append(k.order, jksSlot{idx: 0})
	alias, err := jksUTF(keyAlias)
	if err != nil {
		t.Fatal(err)
	}
	other := make([]byte, 4)
	binary.BigEndian.PutUint32(other, jksTagPrivateKey)
	other = append(other, alias...)
	other = append(other, make([]byte, 8)...) // timestamp
	other = append(other, make([]byte, 4)...) // encrypted key length 0
	other = append(other, make([]byte, 4)...) // chain length 0
	k.others = append(k.others, other)
	k.order = append(k.order, jksSlot{other: true, idx: 0})
	data, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOfflineJava_AddAvoidsPrivateKeyAndUnicodeAliases(t *testing.T) {
	local := javaTestCert(t, "localcert.pem")
	for _, tc := range []struct {
		name     string
		existing string
		cn       string
	}{
		{"private key alias", "added_ca", "Added CA"},
		{"unicode final sigma", "ος", "ΟΣ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv(javaStorePassEnv, "")
			root := t.TempDir()
			rel := "etc/ssl/certs/java/cacerts"
			writeJavaRootFile(t, root, rel, jksWithPrivateKeyAlias(t, local, tc.existing))
			js := openJavaRoot(t, root, "")
			if err := js.Add([]*x509.Certificate{selfSignedCN(t, tc.cn)}); err != nil {
				t.Fatalf("add: %v", err)
			}
			after, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			k, err := parseKeystore(after, "changeit")
			if err != nil {
				t.Fatal(err)
			}
			if len(k.entries) != 2 || len(k.others) != 1 {
				t.Fatalf("entries %d others %d", len(k.entries), len(k.others))
			}
			t.Logf("added alias %q", k.entries[1].alias)
			if javaLowerCase(k.entries[1].alias) == javaLowerCase(tc.existing) {
				t.Fatalf("added alias %q collides with private-key alias %q", k.entries[1].alias, tc.existing)
			}
		})
	}
}

func TestOfflineJava_BackupsScopedToKeystore(t *testing.T) {
	local := javaTestCert(t, "localcert.pem")
	example := javaTestCert(t, "example.crt")
	t.Setenv("HOME", t.TempDir())
	t.Setenv(javaStorePassEnv, "")
	root := t.TempDir()
	ksA := buildJavaKeystore(t, "JKS", "changeit", []string{"local"}, []*x509.Certificate{local})
	ksB := buildJavaKeystore(t, "JKS", "changeit", []string{"example"}, []*x509.Certificate{example})
	writeJavaRootFile(t, root, "etc/ssl/certs/java/cacerts", ksA)
	writeJavaRootFile(t, root, "opt/b/cacerts", ksB)
	a := openJavaRoot(t, root, "")
	b := openJavaRoot(t, root, "/opt/b/cacerts")

	if err := b.Backup(); err != nil {
		t.Fatal(err)
	}
	if latest, err := a.GetLatestBackup(); err != nil || latest != "" {
		t.Fatalf("keystore A sees backup %q (%v) of keystore B", latest, err)
	}
	if latest, err := b.GetLatestBackup(); err != nil || latest == "" {
		t.Fatalf("keystore B latest backup %q: %v", latest, err)
	}
	if err := a.Backup(); err != nil {
		t.Fatal(err)
	}
	la, _ := a.GetLatestBackup()
	lb, _ := b.GetLatestBackup()
	if la == "" || lb == "" || filepath.Dir(la) == filepath.Dir(lb) {
		t.Fatalf("backups not separated: A %q B %q", la, lb)
	}
	if !strings.Contains(filepath.ToSlash(la), "/roots/") {
		t.Fatalf("backup %s not under roots/", la)
	}

	// Restoring B's backup into A is refused, and A is unchanged.
	if err := a.Restore(lb); err == nil || !strings.Contains(err.Error(), "was taken from") {
		t.Fatalf("restore of B's backup into A: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc", "ssl", "certs", "java", "cacerts")); !bytes.Equal(got, ksA) {
		t.Fatal("refused restore changed keystore A")
	}
	// The default restore of B restores B's own backup.
	if err := b.Add([]*x509.Certificate{local}); err != nil {
		t.Fatal(err)
	}
	if err := b.Restore(""); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "opt", "b", "cacerts")); !bytes.Equal(got, ksB) {
		t.Fatal("default restore of B did not bring back B's backup")
	}
}

func TestOfflineJava_ConcurrentAddsKeepBoth(t *testing.T) {
	local := javaTestCert(t, "localcert.pem")
	example := javaTestCert(t, "example.crt")
	t.Setenv("HOME", t.TempDir())
	t.Setenv(javaStorePassEnv, "")
	root := t.TempDir()
	rel := "etc/ssl/certs/java/cacerts"
	writeJavaRootFile(t, root, rel, buildJavaKeystore(t, "JKS", "changeit", []string{"local"}, []*x509.Certificate{local}))
	added := selfSignedCN(t, "Concurrent CA")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, c := range []*x509.Certificate{example, added} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := ForAppInRoot("java", root)
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = CloseOfflineRoot(s) }()
			errs[i] = s.(Modifier).Add([]*x509.Certificate{c})
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	js := openJavaRoot(t, root, "")
	certs, err := js.List(nil)
	if err != nil || len(certs) != 3 {
		t.Fatalf("after concurrent adds: %d certs, err %v", len(certs), err)
	}
}

func TestOfflineJava_DiscoverySkipsFilesInJVMDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	local := javaTestCert(t, "localcert.pem")
	t.Setenv("HOME", t.TempDir())
	t.Setenv(javaStorePassEnv, "")
	root := t.TempDir()
	ks := buildJavaKeystore(t, "JKS", "changeit", []string{"local"}, []*x509.Certificate{local})
	// A regular file, a symlink to it, and a broken symlink sort before the
	// JVM symlink and must not stop discovery.
	writeJavaRootFile(t, root, "usr/lib/jvm/README", []byte("jvms\n"))
	jvm := filepath.Join(root, "usr", "lib", "jvm")
	if err := os.Symlink("README", filepath.Join(jvm, "00-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing-jdk", filepath.Join(jvm, "01-broken")); err != nil {
		t.Fatal(err)
	}
	// The real JDK directory is outside /usr/lib/jvm, so it is found only
	// through the symlink.
	writeJavaRootFile(t, root, "opt/real-jdk/lib/security/cacerts", ks)
	if err := os.Symlink("/opt/real-jdk", filepath.Join(jvm, "java-21")); err != nil {
		t.Fatal(err)
	}
	js := openJavaRoot(t, root, "")
	if want := filepath.Join(root, "opt", "real-jdk", "lib", "security", "cacerts"); js.root.abs(js.path) != want {
		t.Fatalf("discovered %s, want %s", js.root.abs(js.path), want)
	}
	certs, err := js.List(nil)
	if err != nil || len(certs) != 1 {
		t.Fatalf("list: %d certs, err %v", len(certs), err)
	}

	// A JVM symlink that leaves the root is still refused.
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "lib", "security"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "lib", "security", "cacerts"), ks, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "..", "..", filepath.Base(outside)), filepath.Join(jvm, "02-escape")); err != nil {
		t.Fatal(err)
	}
	if st, err := ForAppInRoot("java", root); err == nil {
		_ = CloseOfflineRoot(st)
		t.Fatal("JVM symlink leaving the root accepted")
	} else if !errors.Is(err, ErrRootEscape) {
		t.Fatalf("escaping JVM symlink: %v, want root escape", err)
	}
}
