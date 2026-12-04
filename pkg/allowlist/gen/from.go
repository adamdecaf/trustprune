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

package gen

import (
	"fmt"
	"strings"
)

// FromSources returns the canonical --from values, in help order: the
// all-browser aliases, each Chromium-family registry name, firefox,
// safari, and file.
func FromSources() []string {
	names := make([]string, 0, 4+len(chromiumBrowsers))
	names = append(names, "browser", "browsers")
	for _, b := range chromiumBrowsers {
		names = append(names, b.name)
	}
	names = append(names, "firefox", "safari", "file")
	return names
}

// KnownFromSource reports whether name is a supported --from value,
// including canonical names and recognized aliases such as google-chrome.
func KnownFromSource(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "browser", "browsers", "firefox", "safari", "file":
		return true
	}
	_, ok := chromiumBrowserByName(name)
	return ok
}

// ParseFromSources splits a comma-separated --from value and checks each
// token. Empty tokens after trim are ignored; a value that is only commas
// or whitespace is an error. Unknown names return an error that lists the
// valid sources.
func ParseFromSources(value string) ([]string, error) {
	var names []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !KnownFromSource(part) {
			return nil, fmt.Errorf("unknown --from source %q. Valid sources: %s", part, strings.Join(FromSources(), ", "))
		}
		names = append(names, part)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no --from sources given")
	}
	return names, nil
}
