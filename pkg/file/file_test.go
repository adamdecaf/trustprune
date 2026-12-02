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

package file

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFile__isExecutable(t *testing.T) {
	if IsExecutable("../../testdata/example.crt") {
		t.Error("file isn't executable")
	}

	ex, err := os.Executable()
	if err != nil {
		t.Error(err)
	}
	if !IsExecutable(ex) {
		t.Errorf("go should be executable: %s", ex)
	}
}

func TestFile__existsFile(t *testing.T) {
	loc := "file-test"
	if Exists(loc) {
		t.Fatalf("%s shouldn't exist", loc)
	}

	// Create
	f, err := os.Create(loc)
	if err != nil {
		t.Fatalf("err=%v creating %s", err, loc)
	}
	if !Exists(loc) {
		t.Fatalf("%s should exist", loc)
	}
	if !Exists(f.Name()) {
		t.Fatalf("%s should exist", f.Name())
	}

	// Delete
	err = f.Close()
	if err != nil {
		t.Fatalf("%s should be closable, err=%v", loc, err)
	}
	err = os.Remove(loc)
	if err != nil {
		t.Fatalf("%s wasn't removable err=%v", loc, err)
	}
	if Exists(loc) {
		t.Fatalf("%s shouldn't exist anymore", loc)
	}
	if Exists(f.Name()) {
		t.Fatalf("%s shouldn't exist anymore", f.Name())
	}
}

func TestFile__existsDir(t *testing.T) {
	loc := "./test-dir"
	if Exists(loc) {
		t.Fatalf("%s shouldn't exist yet", loc)
	}

	// Create
	err := os.MkdirAll(loc, os.ModeDir)
	if err != nil {
		t.Fatal(err)
	}

	if !Exists(loc) {
		t.Fatalf("%s exists now", loc)
	}

	// Delete
	err = os.RemoveAll(loc)
	if err != nil {
		t.Fatal(err)
	}
	if Exists(loc) {
		t.Fatalf("%s shouldn't exist anymore", loc)
	}
}

func TestFile__MirrorDir(t *testing.T) {
	src := "../ui"
	dst, err := os.MkdirTemp("", "trustprune-file-test")
	if err != nil {
		t.Fatal(err)
	}

	// Throw in a symlink for fun
	err = os.Symlink("./ui.go", "../ui/f")
	if err != nil {
		var le *os.LinkError
		if errors.As(err, &le) {
			t.Fatal(le.Err)
		}
		t.Fatal(err)
	}
	defer os.Remove("../ui/f")

	// Create an invalid symlink
	err = os.Symlink("./missing", "../ui/bad")
	if err != nil {
		var le *os.LinkError
		if errors.As(err, &le) {
			t.Fatal(le.Err)
		}
		t.Fatal(err)
	}
	defer os.Remove("../ui/bad")

	// mirror
	err = MirrorDir(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dst)

	// Verify the structure is valid
	checks := []struct {
		rel string // relative path after `src` or `dst`
	}{
		// dirs
		{"server"},
		// symlinks
		{"f"},
		//files
		{"ui.go"},
		{"server/server.go"},
	}
	for _, c := range checks {
		sp := filepath.Join(src, c.rel)
		s, _ := os.Stat(sp)
		dp := filepath.Join(dst, c.rel)
		d, _ := os.Stat(dp)

		// compare them as dirs
		if s.IsDir() && d.IsDir() {
			if s.Name() != d.Name() {
				t.Fatalf("%s != %s", s.Name(), d.Name())
			}
			if s.Mode() != d.Mode() {
				t.Fatalf("%s(%v) != %s(%v)", s.Name(), s.Mode(), d.Name(), d.Mode())
			}
			continue
		}
		// compare as symlinks
		if f1, e1 := os.Readlink(sp); e1 == nil && s.Mode()&os.ModeSymlink == 0 && d.Mode()&os.ModeSymlink == 0 {
			// f1, e1 := os.Readlink(sp)
			f2, e2 := os.Readlink(dp)
			if e1 != nil || e2 != nil {
				t.Fatalf("s=%s, e1=%v, d=%s, e2=%v", sp, e1, dp, e2)
			}
			if f1 != f2 {
				t.Fatalf("f1=%s, f2=%s", f1, f2)
			}
			continue
		}
		// compare them as files
		if s.Mode().IsRegular() && d.Mode().IsRegular() {
			// compare them as files
			if s.Size() != d.Size() || s.Mode() != d.Mode() {
				t.Fatalf("%s and %s aren't the same", s.Name(), d.Name())
			}
			continue
		}

		// no check done
		t.Fatalf("no checking done on %s, %s pair", sp, dp)
	}
}

func TestFile__CopyFile(t *testing.T) {
	src := "file_test.go"
	dst := "copyfile-test"

	// copy
	err := CopyFile(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dst)

	// compare contents
	c1, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("reading %s failed, err=%v", src, err)
	}
	c2, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("reading %s failed, err=%v", dst, err)
	}
	if string(c1) != string(c2) {
		t.Fatalf("%s and %s didn't match", src, dst)
	}
}

func TestFile__copyBrokenSymlink(t *testing.T) {
	dir, err := os.MkdirTemp("", "trustprune-file-copyBrokenSymlink")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	// create broken symlink
	src := filepath.Join(dir, "./missing")
	err = os.Symlink(src, filepath.Join(dir, "./broken"))
	if err != nil {
		t.Fatal(err)
	}

	err = CopyFile("./broken", "./out")
	if !os.IsNotExist(err) { // making sure it's "no such file or directory"
		t.Error(err)
	}

	_, err = os.Readlink("./broken")
	if err == nil {
		t.Error("expected error")
	}
	if !os.IsNotExist(err) {
		t.Error(err)
	}
}
