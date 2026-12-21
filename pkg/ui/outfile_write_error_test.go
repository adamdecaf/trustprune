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

package ui

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishOutfileCallbackWriteErrorNamesDestination(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.json")

	staging := errors.New("no space left on device")
	err := publishOutfile(path, func(w io.Writer) error {
		f, ok := w.(*os.File)
		if !ok {
			t.Fatalf("staging writer is %T, want *os.File", w)
		}
		return &os.PathError{Op: "write", Path: f.Name(), Err: staging}
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if got, want := err.Error(), "cannot write "+path+": no space left on device"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if !errors.Is(err, staging) {
		t.Errorf("cause not preserved: %v", err)
	}
	if strings.Contains(err.Error(), ".trustprune-out-") {
		t.Errorf("error exposes staging file: %v", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("destination created on failure: %v", statErr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("staging file left behind: %v", entries)
	}

	other := errors.New("encode failed")
	err = publishOutfile(path, func(io.Writer) error { return other })
	if !errors.Is(err, other) || err.Error() != "encode failed" {
		t.Errorf("unrelated callback error changed: %v", err)
	}

	otherPath := &os.PathError{Op: "read", Path: "input.pem", Err: os.ErrPermission}
	err = publishOutfile(path, func(io.Writer) error { return otherPath })
	if err == nil || err.Error() != otherPath.Error() {
		t.Errorf("path error for another file changed: %v", err)
	}
}
