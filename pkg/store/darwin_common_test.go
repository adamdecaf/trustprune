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

package store

import (
	"errors"
	"strings"
	"testing"
)

func TestDedupeCertsByFingerprint(t *testing.T) {
	t.Parallel()
	c := distinctStoreCerts(t, 2)
	got := dedupeCertsByFingerprint(append(c, nil, c[0], c[1], c[0]))
	if len(got) != 2 || got[0] != c[0] || got[1] != c[1] {
		t.Fatalf("got %d certs", len(got))
	}
}

func TestDumpTrustSettingsErr(t *testing.T) {
	t.Parallel()
	exit1 := errors.New("exit status 1")
	if err := dumpTrustSettingsErr("admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := dumpTrustSettingsErr("admin", []byte("SecTrustSettingsCopyCertificates: No Trust Settings were found.\n"), exit1); err != nil {
		t.Fatalf("no settings is empty, not an error: %v", err)
	}
	err := dumpTrustSettingsErr("user", []byte("SecTrustSettingsCopyCertificates: User interaction is not allowed.\n"), exit1)
	if err == nil || !errors.Is(err, exit1) || !strings.Contains(err.Error(), "user domain") || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("err %v", err)
	}
	if err := dumpTrustSettingsErr("system", nil, exit1); err == nil {
		t.Fatal("a failure with no output must be an error")
	}
}

func TestDarwinEntryState(t *testing.T) {
	t.Parallel()
	login := darwinEntryState("/Users/a b/Library/Keychains/login.keychain-db", "trusted")
	system := darwinEntryState("/Library/Keychains/System.keychain", "trusted")
	if login == system {
		t.Fatal("keychain is not part of the state")
	}
	if strings.ContainsAny(login, " ") {
		t.Fatalf("state %q has a space", login)
	}
	if darwinEntryState("/k", "denied") == darwinEntryState("/k", "trusted") {
		t.Fatal("trust is not part of the state")
	}
}
