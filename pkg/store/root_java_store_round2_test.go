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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOfflineBackupPathUnder_PerKeystoreJavaLayout(t *testing.T) {
	parent := filepath.Join(string(filepath.Separator), "home", "u", ".trustprune")
	j := func(parts ...string) string { return filepath.Join(append([]string{parent}, parts...)...) }
	cases := []struct {
		path string
		want bool
	}{
		{j("roots", "abc", "linux", "trustprune-backup-20261223T000000Z"), true},
		{j("roots", "abc", "java", "0123456789abcdef", "trustprune-backup-20261223T000000Z"), true},
		{j("roots", "abc", "openssl", "0123456789abcdef", "trustprune-backup-20261223T000000Z"), false},
		{j("java", "cacerts-1.bck"), false},
		{j("roots", "abc", "java"), false},
	}
	for _, c := range cases {
		if got := offlineBackupPathUnder(parent, c.path); got != c.want {
			t.Errorf("offlineBackupPathUnder(%s) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestOfflineJava_BackupSourceKeepsPathSpaces(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("names ending in a space are not supported on windows")
	}
	local := javaTestCert(t, "localcert.pem")
	t.Setenv("HOME", t.TempDir())
	t.Setenv(javaStorePassEnv, "")
	root := t.TempDir()
	rel := "jdk/cacerts "
	ks := buildJavaKeystore(t, "JKS", "changeit", []string{"local"}, []*x509.Certificate{local})
	writeJavaRootFile(t, root, rel, ks)
	js := openJavaRoot(t, root, "/"+rel)
	if err := js.Backup(); err != nil {
		t.Fatal(err)
	}
	latest, err := js.GetLatestBackup()
	if err != nil || latest == "" {
		t.Fatalf("latest backup %q: %v", latest, err)
	}
	if err := js.Add([]*x509.Certificate{javaTestCert(t, "example.crt")}); err != nil {
		t.Fatal(err)
	}
	if err := js.Restore(latest); err != nil {
		t.Fatalf("explicit restore of own backup: %v", err)
	}
	if err := js.Restore(""); err != nil {
		t.Fatalf("default restore: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "jdk", "cacerts ")); !bytes.Equal(got, ks) {
		t.Fatal("restore did not bring back the backup")
	}
}

func TestOfflineJava_RestoreChecksSymlinkAliasSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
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
	lb, err := b.GetLatestBackup()
	if err != nil || lb == "" {
		t.Fatalf("backup of B %q: %v", lb, err)
	}
	alias := filepath.Join(t.TempDir(), "saved.jks")
	if err := os.Symlink(filepath.Join(lb, javaBackupFilename), alias); err != nil {
		t.Fatal(err)
	}
	if err := a.Restore(alias); err == nil || !strings.Contains(err.Error(), "was taken from") {
		t.Fatalf("restore of an alias of B's backup into A: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "etc", "ssl", "certs", "java", "cacerts")); !bytes.Equal(got, ksA) {
		t.Fatal("refused restore changed keystore A")
	}
	// A standalone keystore file under any name is still accepted.
	standalone := filepath.Join(t.TempDir(), "copy.jks")
	if err := os.WriteFile(standalone, ksB, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.Restore(standalone); err != nil {
		t.Fatalf("restore of a standalone keystore: %v", err)
	}
}
