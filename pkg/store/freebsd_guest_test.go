// Copyright 2018 Adam Shannon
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

//go:build freebsd
// +build freebsd

package store

import (
	"runtime"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/allowlist"
)

// These run against the real certctl layout of the machine (the FreeBSD CI
// guest). They only read; allowlist runs as a dry-run.

func TestFreebsdGuest_ListAndDetect(t *testing.T) {
	certs, err := Platform().List(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) == 0 {
		t.Fatal("expected certctl to trust at least one certificate")
	}
	t.Logf("%d trusted certificates", len(certs))

	st := detectFreebsd(hostFreebsdLayout(), runtime.GOOS)
	if !st.Found || st.Path == "" {
		t.Fatalf("detectPlatform: %+v", st)
	}
	if info := Platform().(Informer).GetInfo(); info.Version == "" {
		t.Fatalf("no FreeBSD release detected: %+v", info)
	}
}

func TestFreebsdGuest_DryRunAllowlistWritesNothing(t *testing.T) {
	certs, err := Platform().List(nil)
	if err != nil || len(certs) < 2 {
		t.Fatalf("list: %d certs, err=%v", len(certs), err)
	}
	buf := enableDryRunCaptureAny(t)

	if err := Platform().(Modifier).Remove(allowlist.FromCertificates(certs[:1])); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "dry-run") || !strings.Contains(out, "rehash") {
		t.Fatalf("dry-run output:\n%s", out)
	}

	after, err := Platform().List(nil)
	if err != nil || len(after) != len(certs) {
		t.Fatalf("dry-run changed the trusted set: %d -> %d (err=%v)", len(certs), len(after), err)
	}
}
