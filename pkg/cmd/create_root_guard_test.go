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

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
	"github.com/adamdecaf/trustprune/pkg/certutil"
)

func TestCreateInRoot_RefusesDebianCASourceOutputs(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	root := t.TempDir()
	local, err := os.ReadFile(filepath.Join("..", "..", "testdata", "localcert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(filepath.Join("..", "..", "testdata", "example.crt"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(guest string, data []byte) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(guest))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/share/ca-certificates/mozilla/Local.crt", local)
	write("usr/share/ca-certificates/mozilla/Example.crt", example)
	write("usr/local/share/ca-certificates/Extra.crt", example)
	write("etc/ca-certificates.conf", []byte("mozilla/Local.crt\nmozilla/Example.crt\n"))
	write("etc/ssl/certs/ca-certificates.crt", append(append([]byte{}, local...), example...))

	certs, err := certutil.ParsePEM(local)
	if err != nil || len(certs) == 0 {
		t.Fatalf("localcert.pem: %v", err)
	}
	alPath := writeCreateAllowlist(t, allowlist.FromCertificates(certs[:1]))

	for _, guest := range []string{
		"usr/share/ca-certificates/mozilla/Local.crt",
		"usr/share/ca-certificates/new.pem",
		"usr/local/share/ca-certificates/Extra.crt",
		"usr/local/share/ca-certificates/new.pem",
		"etc/ca-certificates.conf",
	} {
		out := filepath.Join(root, filepath.FromSlash(guest))
		before, readErr := os.ReadFile(out)
		err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: out})
		if err == nil || !strings.Contains(err.Error(), "CA source") {
			t.Errorf("create --out %s: err = %v, want refusal of the CA source", guest, err)
		}
		after, afterErr := os.ReadFile(out)
		if readErr == nil && (afterErr != nil || string(after) != string(before)) {
			t.Errorf("create --out %s changed the file", guest)
		}
		if readErr != nil && afterErr == nil {
			t.Errorf("create --out %s wrote a new file in a CA source directory", guest)
		}
	}

	// An output outside the root is written.
	out := filepath.Join(t.TempDir(), "out.pem")
	if err := CreateInRoot("", root, CreateOptions{AllowlistPath: alPath, Out: out}); err != nil {
		t.Fatalf("create --out outside the root: %v", err)
	}
	if data, err := os.ReadFile(out); err != nil || len(data) == 0 {
		t.Errorf("output outside the root not written: %v", err)
	}
}
