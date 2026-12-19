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

package verify

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseHost(t *testing.T) {
	ok := []struct {
		in   string
		want Host
	}{
		{"example.com", Host{"example.com", "443"}},
		{"  Example.COM.  ", Host{"example.com", "443"}},
		{"example.com:8443", Host{"example.com", "8443"}},
		{"example.com:0443", Host{"example.com", "443"}},
		{"127.0.0.1", Host{"127.0.0.1", "443"}},
		{"127.0.0.1:80", Host{"127.0.0.1", "80"}},
		{"::1", Host{"::1", "443"}},
		{"[::1]", Host{"::1", "443"}},
		{"[::1]:8443", Host{"::1", "8443"}},
		{"[2001:db8::1]:443", Host{"2001:db8::1", "443"}},
		{"https://example.com", Host{"example.com", "443"}},
		{"HTTPS://example.com/", Host{"example.com", "443"}},
		{"https://example.com:9443", Host{"example.com", "9443"}},
		{"https://[::1]:444", Host{"::1", "444"}},
		{"xn--bcher-kva.example", Host{"xn--bcher-kva.example", "443"}},
	}
	for _, tc := range ok {
		got, err := ParseHost(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseHost(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
	bad := []string{
		"", "   ", ":443", "example.com:", "example.com:0", "example.com:65536",
		"example.com:https", "example.com:-1", "http://example.com",
		"https://example.com/path", "https://example.com?q=1", "https://user@example.com",
		"https://example.com?", "https://example.com/?", "https://example.com#",
		"https://example.com/#", "https://example.com?#",
		"example.com/path", "exa mple.com", "-bad.example", "bad-.example",
		"[::1", "[::1]x", "[not-an-ip]", "[::1]:", "1::2::3", "a:b:c",
		"https://",
	}
	for _, in := range bad {
		if got, err := ParseHost(in); err == nil {
			t.Errorf("ParseHost(%q) = %+v, want an error", in, got)
		}
	}
}

func TestParseHost_Addr(t *testing.T) {
	h, _ := ParseHost("::1")
	if h.Addr() != "[::1]:443" {
		t.Fatalf("Addr %q", h.Addr())
	}
}

func TestParseHosts_DedupAndOrder(t *testing.T) {
	got, err := ParseHosts("b.example, a.example,, B.EXAMPLE:443, a.example:8443, https://a.example/, [::1], ::1")
	if err != nil {
		t.Fatal(err)
	}
	want := []Host{{"b.example", "443"}, {"a.example", "443"}, {"a.example", "8443"}, {"::1", "443"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, in := range []string{"", " , ,"} {
		if _, err := ParseHosts(in); err == nil {
			t.Errorf("ParseHosts(%q): want an error", in)
		}
	}
	if _, err := ParseHosts("good.example,bad host"); err == nil || !strings.Contains(err.Error(), "bad host") {
		t.Errorf("invalid item: %v", err)
	}
}

func TestLoadHostsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.txt")
	content := "# hosts to check\n\n  a.example  \n\tb.example:8443\n   # indented comment\nA.example\n[::1]:443\nhttps://c.example\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadHostsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []Host{{"a.example", "443"}, {"b.example", "8443"}, {"::1", "443"}, {"c.example", "443"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("# nothing\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostsFile(empty); err == nil {
		t.Error("file with no hosts: want an error")
	}
	if _, err := LoadHostsFile(filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("missing file: want an error")
	}
	comma := filepath.Join(dir, "comma.txt")
	if err := os.WriteFile(comma, []byte("a.example,b.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostsFile(comma); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("comma-separated line: %v", err)
	}
}
