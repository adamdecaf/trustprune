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

import "path/filepath"

// driveCurrentDir returns the absolute current directory of the Windows
// drive named by vol, such as "D:". filepath.Abs calls GetFullPathName,
// which returns that drive's own current directory, and cleans it.
func driveCurrentDir(vol string) (string, error) {
	return filepath.Abs(vol)
}
