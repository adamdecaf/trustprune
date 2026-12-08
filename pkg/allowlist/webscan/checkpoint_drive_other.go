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

//go:build !windows

package webscan

import "fmt"

// driveCurrentDir is only meaningful on Windows, where a path such as
// "D:foo" is relative to drive D's own current directory. Other systems
// have no volume names, so this is never called.
func driveCurrentDir(vol string) (string, error) {
	return "", fmt.Errorf("drive-relative paths are not supported: %s", vol)
}
