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

package mobileconfig

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 4122 UUID version 5 is SHA-1; not a signing key
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strings"
)

// uuidNamespace is the RFC 4122 URL namespace UUID, used only to
// derive stable payload identifiers (UUID version 5). It is not a
// signing or encryption key.
var uuidNamespace = [16]byte{
	0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1,
	0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
}

func sha256Sum(b []byte) [32]byte {
	return sha256.Sum256(b)
}

func uuidV5(name string) string {
	h := sha1.New() //nolint:gosec // G401: RFC 4122 UUID version 5 is SHA-1; not a signing key
	_, _ = h.Write(uuidNamespace[:])
	_, _ = h.Write([]byte(name))
	sum := h.Sum(nil)
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeKey(b *strings.Builder, key string) {
	b.WriteString("\t<key>")
	b.WriteString(xmlEscape(key))
	b.WriteString("</key>\n")
}

func writeString(b *strings.Builder, key, value string) {
	writeKey(b, key)
	b.WriteString("\t<string>")
	b.WriteString(xmlEscape(value))
	b.WriteString("</string>\n")
}

func writeInteger(b *strings.Builder, key string, n int) {
	writeKey(b, key)
	fmt.Fprintf(b, "\t<integer>%d</integer>\n", n)
}

func writeIndentedString(b *strings.Builder, tabs int, key, value string) {
	ind := strings.Repeat("\t", tabs)
	b.WriteString(ind)
	b.WriteString("<key>")
	b.WriteString(xmlEscape(key))
	b.WriteString("</key>\n")
	b.WriteString(ind)
	b.WriteString("<string>")
	b.WriteString(xmlEscape(value))
	b.WriteString("</string>\n")
}

func writeData(b *strings.Builder, tabs int, key string, raw []byte) {
	ind := strings.Repeat("\t", tabs)
	b.WriteString(ind)
	b.WriteString("<key>")
	b.WriteString(xmlEscape(key))
	b.WriteString("</key>\n")
	b.WriteString(ind)
	b.WriteString("<data>\n")
	enc := base64.StdEncoding.EncodeToString(raw)
	for i := 0; i < len(enc); i += 52 {
		end := i + 52
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(ind)
		b.WriteString(enc[i:end])
		b.WriteByte('\n')
	}
	b.WriteString(ind)
	b.WriteString("</data>\n")
}

func writeIndentedInteger(b *strings.Builder, tabs int, key string, n int) {
	ind := strings.Repeat("\t", tabs)
	b.WriteString(ind)
	b.WriteString("<key>")
	b.WriteString(xmlEscape(key))
	b.WriteString("</key>\n")
	b.WriteString(ind)
	fmt.Fprintf(b, "<integer>%d</integer>\n", n)
}
