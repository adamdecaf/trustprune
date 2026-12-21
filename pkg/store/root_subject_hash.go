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

package store

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // OpenSSL subject hashes are SHA-1 by definition
	"encoding/binary"
	"errors"
	"sort"
	"unicode/utf16"
)

// subjectHash is the OpenSSL subject hash of cert, as printed by
// openssl x509 -subject_hash and used by openssl rehash for the
// <hash>.<n> links in /etc/ssl/certs: the first four bytes of the SHA-1 of
// the canonical encoding of the subject name, as a little-endian number.
func subjectHash(subjectDER []byte) (uint32, error) {
	canon, err := canonicalName(subjectDER)
	if err != nil {
		return 0, err
	}
	sum := sha1.Sum(canon) //nolint:gosec // OpenSSL subject hashes are SHA-1 by definition
	return binary.LittleEndian.Uint32(sum[:4]), nil
}

type derTLV struct {
	tag      byte
	full     []byte // tag, length, and value
	value    []byte
	next     int
	hdrStart int
}

func readTLV(b []byte, i int) (derTLV, error) {
	if i+2 > len(b) {
		return derTLV{}, errors.New("truncated DER")
	}
	t := derTLV{tag: b[i], hdrStart: i}
	l := int(b[i+1])
	j := i + 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || j+n > len(b) {
			return derTLV{}, errors.New("invalid DER length")
		}
		l = 0
		for _, c := range b[j : j+n] {
			l = l<<8 | int(c)
		}
		j += n
	}
	if l < 0 || j+l > len(b) {
		return derTLV{}, errors.New("truncated DER value")
	}
	t.full = b[i : j+l]
	t.value = b[j : j+l]
	t.next = j + l
	return t, nil
}

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)} //nolint:gosec // n < 0x80
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n)}, b...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(b))}, b...) //nolint:gosec // at most 4 length bytes
}

func derEncode(tag byte, v []byte) []byte {
	out := append([]byte{tag}, derLen(len(v))...)
	return append(out, v...)
}

// stringToUTF8 converts the string types OpenSSL canonicalizes to UTF-8.
// ok is false for other types, which OpenSSL copies unchanged.
func stringToUTF8(tag byte, v []byte) (out []byte, ok bool) {
	switch tag {
	case 0x0c: // UTF8String
		return v, true
	case 0x13, 0x16, 0x14, 0x1a: // PrintableString, IA5String, T61String, VisibleString
		r := make([]rune, len(v))
		for i, c := range v {
			r[i] = rune(c)
		}
		return []byte(string(r)), true
	case 0x1e: // BMPString
		if len(v)%2 != 0 {
			return nil, false
		}
		u := make([]uint16, len(v)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(v[2*i:])
		}
		return []byte(string(utf16.Decode(u))), true
	case 0x1c: // UniversalString
		if len(v)%4 != 0 {
			return nil, false
		}
		var sb bytes.Buffer
		for i := 0; i < len(v); i += 4 {
			sb.WriteRune(rune(binary.BigEndian.Uint32(v[i:]))) //nolint:gosec // invalid code points become U+FFFD
		}
		return sb.Bytes(), true
	}
	return nil, false
}

func isASN1Space(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// canonString trims and collapses ASCII whitespace and lowercases ASCII
// letters, leaving bytes with the high bit set unchanged.
func canonString(s []byte) []byte {
	start, end := 0, len(s)
	for start < end && isASN1Space(s[start]) {
		start++
	}
	for end > start && isASN1Space(s[end-1]) {
		end--
	}
	s = s[start:end]
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c >= 0x80:
			out = append(out, c)
			i++
		case isASN1Space(c):
			out = append(out, ' ')
			for i < len(s) && s[i] < 0x80 && isASN1Space(s[i]) {
				i++
			}
		default:
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
			i++
		}
	}
	return out
}

// canonicalName returns the OpenSSL canonical encoding of the DER-encoded
// X.509 Name subjectDER, without the leading SEQUENCE header.
func canonicalName(subjectDER []byte) ([]byte, error) {
	name, err := readTLV(subjectDER, 0)
	if err != nil {
		return nil, err
	}
	if name.tag != 0x30 {
		return nil, errors.New("subject is not a SEQUENCE")
	}
	var out []byte
	for i := 0; i < len(name.value); {
		rdn, err := readTLV(name.value, i)
		if err != nil {
			return nil, err
		}
		i = rdn.next
		var ents [][]byte
		for j := 0; j < len(rdn.value); {
			atv, err := readTLV(rdn.value, j)
			if err != nil {
				return nil, err
			}
			j = atv.next
			oid, err := readTLV(atv.value, 0)
			if err != nil {
				return nil, err
			}
			val, err := readTLV(atv.value, oid.next)
			if err != nil {
				return nil, err
			}
			var entry []byte
			if u, ok := stringToUTF8(val.tag, val.value); ok {
				entry = append(append([]byte{}, oid.full...), derEncode(0x0c, canonString(u))...)
			} else {
				entry = append([]byte{}, atv.value...)
			}
			ents = append(ents, derEncode(0x30, entry))
		}
		// DER SET OF elements are sorted by their encodings.
		sort.Slice(ents, func(a, b int) bool { return bytes.Compare(ents[a], ents[b]) < 0 })
		out = append(out, derEncode(0x31, bytes.Join(ents, nil))...)
	}
	return out, nil
}
