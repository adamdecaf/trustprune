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

package file

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckOutDestination(t *testing.T) {
	dir := t.TempDir()
	if err := CheckOutDestination(dir); err == nil || err.Error() != "cannot write "+dir+": is a directory" {
		t.Errorf("directory: err=%v", err)
	}
	regular := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckOutDestination(regular); err != nil {
		t.Errorf("regular file: err=%v", err)
	}
	if err := CheckOutDestination(filepath.Join(dir, "missing", "out.txt")); err != nil {
		t.Errorf("missing path: err=%v", err)
	}
}

func TestOutWriteError(t *testing.T) {
	if err := OutWriteError("out.txt", nil); err != nil {
		t.Errorf("nil: %v", err)
	}
	pe := &os.PathError{Op: "open", Path: "/x/.trustprune-out-123", Err: os.ErrNotExist}
	err := OutWriteError("/x/out.txt", pe)
	if got, want := err.Error(), "cannot write /x/out.txt: file does not exist"; got != want {
		t.Errorf("PathError: got %q, want %q", got, want)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("PathError: cause not preserved")
	}
	le := &os.LinkError{Op: "rename", Old: ".trustprune-out-1", New: "d", Err: errors.New("file exists")}
	if got, want := OutWriteError("d", le).Error(), "cannot write d: file exists"; got != want {
		t.Errorf("LinkError: got %q, want %q", got, want)
	}
	plain := errors.New("disk full")
	if got, want := OutWriteError("o", plain).Error(), "cannot write o: disk full"; got != want {
		t.Errorf("plain: got %q, want %q", got, want)
	}
	once := OutWriteError("o", plain)
	if again := OutWriteError("o", fmt.Errorf("outer: %w", once)); again.Error() != "outer: cannot write o: disk full" {
		t.Errorf("wrapped differently: %v", again)
	}
	if again := OutWriteError("o", once); again.Error() != once.Error() || !errors.Is(again, plain) {
		t.Errorf("same path wrapped twice: %v", again)
	}
}
