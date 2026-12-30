// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//	https://www.gnu.org/licenses/gpl-3.0.html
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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrapKeytoolErrorCleanMessages(t *testing.T) {
	exitErr := errors.New("exit status 1")
	cases := []struct {
		name   string
		stderr string
		want   string
	}{
		{"jks wrong password", "keytool error: java.io.IOException: Keystore was tampered with, or password was incorrect", "java keystore /ks/cacerts: wrong password; set TRUSTPRUNE_JAVA_STOREPASS to the keystore password"},
		{"pkcs12 wrong password", "keytool error: java.io.IOException: keystore password was incorrect", "java keystore /ks/cacerts: wrong password; set TRUSTPRUNE_JAVA_STOREPASS to the keystore password"},
		{"not a keystore", "keytool error: java.security.KeyStoreException: Unrecognized keystore format. Please load it with a specified type", "java keystore /ks/cacerts: not a JKS or PKCS#12 keystore"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := wrapKeytoolError("/ks/cacerts", exitErr, "", tc.stderr, false, false)
			if err.Error() != tc.want {
				t.Errorf("got %q, want %q", err, tc.want)
			}
		})
	}
}

func TestWrapKeytoolErrorDoesNotExposeExitCoder(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not installed")
	}
	runErr := exec.Command("sh", "-c", "exit 3").Run()
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) {
		t.Fatalf("want exit error, got %v", runErr)
	}
	got := wrapKeytoolError("/ks/cacerts", runErr, "", "keytool error: something else", false, false)
	if errors.As(got, &ee) {
		t.Errorf("keytool failure exposes the exit error: %v", got)
	}
}

func TestOfflineJavaKeystoreCleanErrors(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"local-jks.cacerts", "local-p12.cacerts"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java-root", name))
		if err != nil {
			t.Fatal(err)
		}
		writeJavaRootFile(t, root, "etc/"+name, data)
	}
	writeJavaRootFile(t, root, "etc/notks", []byte("not a keystore"))

	t.Setenv(javaStorePassEnv, "wrong")
	for _, name := range []string{"local-jks.cacerts", "local-p12.cacerts"} {
		s := openJavaRoot(t, root, "/etc/"+name)
		_, err := s.List(nil)
		want := "wrong password; set TRUSTPRUNE_JAVA_STOREPASS"
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "store/java:") {
			t.Errorf("%s: err = %v, want clean wrong-password error", name, err)
		}
	}
	s := openJavaRoot(t, root, "/etc/notks")
	_, err := s.List(nil)
	if err == nil || !strings.Contains(err.Error(), "not a JKS or PKCS#12 keystore") || strings.Contains(err.Error(), "store/java:") {
		t.Errorf("notks: err = %v, want clean format error", err)
	}
}

func TestWrapKeytoolErrorJDK8InvalidFormat(t *testing.T) {
	got := wrapKeytoolError("/ks/cacerts", errors.New("exit status 1"), "", "keytool error: java.io.IOException: Invalid keystore format", false, false)
	want := "java keystore /ks/cacerts: not a JKS or PKCS#12 keystore"
	if got.Error() != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestJavaKeystoreErrorsEscapeControlCharacters(t *testing.T) {
	bad := "/ks/bad\nname.jks"
	for name, err := range map[string]error{
		"password": javaKeystorePasswordError(bad),
		"format":   javaKeystoreFormatError(bad),
	} {
		if strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `"/ks/bad\nname.jks"`) {
			t.Errorf("%s: error %q is not a single line with a quoted path", name, err)
		}
	}
	// Ordinary paths stay unquoted.
	if got := javaKeystoreFormatError("/ks/my store.jks").Error(); !strings.HasPrefix(got, "java keystore /ks/my store.jks: ") {
		t.Errorf("ordinary path changed: %q", got)
	}
}

func TestWrapKeytoolErrorKeepsStdoutErrorAlongsideStderrWarning(t *testing.T) {
	got := wrapKeytoolError(
		"/ks/cacerts",
		errors.New("exit status 1"),
		"keytool error: java.io.FileNotFoundException: /ks/cacerts (Permission denied)",
		"Warning: use -cacerts option to access cacerts keystore",
		false,
		false,
	)
	if !strings.Contains(got.Error(), "Permission denied") || !strings.Contains(got.Error(), "Warning: use -cacerts") {
		t.Errorf("got %q, want both stdout error and stderr warning", got)
	}
}
