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

package httputil

import (
	"net/url"
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	t.Parallel()

	withSecrets := func(raw, user, pass, token string) string {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" || pass != "" {
			u.User = url.UserPassword(user, pass)
		}
		if token != "" {
			q := u.Query()
			q.Set("token", token)
			u.RawQuery = q.Encode()
		}
		return u.String()
	}

	plain := "https://example.com/ca.pem"
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "plain", in: plain, want: "https://example.com/ca.pem"},
		{name: "password", in: withSecrets(plain, "user", "s3cret", ""), want: "https://user:" + redactedValue + "@example.com/ca.pem"},
		{name: "query", in: withSecrets(plain, "", "", "s3cret-token"), want: "https://example.com/ca.pem?token=xxxxx"},
		{name: "password and query", in: withSecrets(plain, "user", "s3cret", "s3cret-token"), want: "https://user:" + redactedValue + "@example.com/ca.pem?token=" + redactedValue},
		{name: "local path", in: "/tmp/allowlist.yaml", want: "/tmp/allowlist.yaml"},
		{name: "windows drive", in: `C:\allowlist.yaml`, want: `C:\allowlist.yaml`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := RedactURL(tc.in)
			if got != tc.want {
				t.Fatalf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	got := RedactURL(withSecrets(plain, "user", "s3cret", "s3cret-token"))
	if strings.Contains(got, "s3cret") {
		t.Fatalf("secret leaked: %q", got)
	}
}
