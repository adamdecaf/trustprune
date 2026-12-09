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

//go:build windows

package webscan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAbsNoCleanUsesOtherDriveCurrentDirectory(t *testing.T) {
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	origVol := filepath.VolumeName(orig)
	base := t.TempDir()
	scan := filepath.Join(base, "scan")
	if err := os.Mkdir(scan, 0o700); err != nil {
		t.Fatal(err)
	}

	// Map a spare drive letter to a temp directory so the test does not
	// depend on a second physical drive.
	var drive string
	for c := 'Z'; c >= 'E'; c-- {
		letter := string(c) + ":"
		if _, err := os.Stat(letter + `\`); err == nil {
			continue
		}
		if out, err := exec.Command("subst", letter, base).CombinedOutput(); err != nil {
			t.Logf("subst %s: %v: %s", letter, err, out)
			continue
		}
		drive = letter
		break
	}
	if drive == "" {
		t.Skip("no spare drive letter for subst")
	}
	t.Cleanup(func() {
		_ = os.Chdir(orig)
		_ = exec.Command("subst", drive, "/d").Run()
	})
	if strings.EqualFold(drive, origVol) {
		t.Skip("spare drive is the current drive")
	}

	// Make drive\scan the current directory of the spare drive, then go
	// back to the original directory on the original drive.
	if err := os.Chdir(drive + `\scan`); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(orig); err != nil {
		t.Fatal(err)
	}
	if wd, _ := os.Getwd(); !strings.EqualFold(filepath.Clean(wd), filepath.Clean(orig)) {
		t.Fatalf("working directory changed: %q want %q", wd, orig)
	}

	perDrive, err := filepath.Abs(drive)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Clean(perDrive), drive+`\scan`) {
		t.Skipf("could not set %s current directory: filepath.Abs(%s)=%q", drive, drive, perDrive)
	}

	// Neither result.yaml exists. "D:result.yaml" is D:\scan\result.yaml,
	// not D:\result.yaml.
	alias := drive + `result.yaml`
	inScan := drive + `\scan\result.yaml`
	atRoot := drive + `\result.yaml`
	got, err := absNoClean(alias)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(got, inScan) {
		t.Fatalf("absNoClean(%q)=%q want %q", alias, got, inScan)
	}
	same, err := SameFilePath(alias, inScan)
	if err != nil {
		t.Fatal(err)
	}
	if !same {
		t.Fatalf("SameFilePath(%q, %q)=false", alias, inScan)
	}
	same, err = SameFilePath(alias, atRoot)
	if err != nil {
		t.Fatal(err)
	}
	if same {
		t.Fatalf("SameFilePath(%q, %q)=true; the drive root was used instead of the drive's current directory", alias, atRoot)
	}
}
