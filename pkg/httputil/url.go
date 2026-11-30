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

package httputil

import "net/url"

const redactedValue = "xxxxx"

// RedactURL returns ref with userinfo passwords and query values
// masked so the result can be included in error messages and UI.
// Passwords use url.URL.Redacted. Query values are replaced with
// "xxxxx" as well; query keys are kept. A value that cannot be parsed
// is replaced so the raw string is not printed. Local paths (no
// scheme, or a Windows drive letter) are returned unchanged.
func RedactURL(ref string) string {
	u, err := url.Parse(ref)
	if err != nil {
		return "invalid URL"
	}
	if u.Scheme == "" {
		return ref
	}
	// url.Parse lowercases the scheme and reports "c" for C:\path and C:/path.
	if len(u.Scheme) == 1 && u.Scheme[0] >= 'a' && u.Scheme[0] <= 'z' {
		return ref
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k, vs := range q {
			for i := range vs {
				if vs[i] != "" {
					q[k][i] = redactedValue
				}
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.Redacted()
}
