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
)

// errIsDirectory is the cause reported when an --out path is an existing
// directory.
var errIsDirectory = errors.New("is a directory")

// CheckOutDestination reports an error naming path when path is an
// existing directory, so an --out write fails before any temporary file
// is created beside it. A path that does not exist, or that cannot be
// stated, is left for the write itself to report.
func CheckOutDestination(path string) error {
	// #nosec G703 -- --out is the user-requested output path
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if st.IsDir() {
		return OutWriteError(path, errIsDirectory)
	}
	return nil
}

// OutWriteError wraps a failed --out write so the message names the path
// the user gave instead of an internal temporary file. The cause of an
// os.PathError or os.LinkError is kept, and the result still unwraps to
// err. An error that already names path is returned unchanged.
func OutWriteError(path string, err error) error {
	if err == nil {
		return nil
	}
	var already *outWriteError
	if errors.As(err, &already) && already.path == path {
		return err
	}
	cause := err
	var pe *os.PathError
	var le *os.LinkError
	switch {
	case errors.As(err, &pe):
		cause = pe.Err
	case errors.As(err, &le):
		cause = le.Err
	}
	return &outWriteError{path: path, cause: cause, err: err}
}

type outWriteError struct {
	path  string
	cause error
	err   error
}

func (e *outWriteError) Error() string {
	return fmt.Sprintf("cannot write %s: %v", e.path, e.cause)
}

func (e *outWriteError) Unwrap() error {
	return e.err
}
