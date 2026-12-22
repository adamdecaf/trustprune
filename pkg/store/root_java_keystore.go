// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // legacy PKCS#12 keystores encrypt with 3DES
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // JKS integrity and legacy PKCS#12 KDFs use SHA-1 by definition
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/adamdecaf/trustprune/pkg/certutil"
)

// keystoreEntry is one trusted certificate entry of a Java keystore.
type keystoreEntry struct {
	alias string
	cert  *x509.Certificate
	when  time.Time
	// raw is the encoded entry (JKS) or safe bag (PKCS#12), kept so entries
	// that are rewritten keep their attributes. Nil for new entries.
	raw []byte
	// aliasPresent is false for a PKCS#12 trusted certificate bag without a
	// friendlyName attribute, which Java loads under a generated numeric
	// alias. JKS entries and new entries always carry an alias.
	aliasPresent bool
	// origCert is the certificate the entry was parsed with, kept to reject
	// replacing the certificate of a retained entry in place, which the
	// writers cannot serialize because they keep the encoded entry.
	origCert *x509.Certificate
}

type keystoreFormat int

const (
	keystoreUnknown keystoreFormat = iota
	keystoreJKS
	keystorePKCS12
)

// parsedKeystore is a decoded Java keystore. Entries that are not trusted
// certificates (private keys, secret keys) are kept verbatim.
type parsedKeystore struct {
	format  keystoreFormat
	version uint32
	entries []keystoreEntry
	others  [][]byte // JKS: encoded non-certificate entries, in file order
	// order interleaves entries and others for JKS: index into one list.
	order []jksSlot
	p12   *pkcs12Layout
}

type jksSlot struct {
	other bool
	idx   int
}

var (
	errKeystorePassword = errors.New("keystore password was incorrect")
	errKeystoreFormat   = errors.New("not a JKS or PKCS#12 keystore")
)

func detectKeystoreFormat(data []byte) keystoreFormat {
	if len(data) >= 4 && binary.BigEndian.Uint32(data[:4]) == 0xfeedfeed {
		return keystoreJKS
	}
	if len(data) > 0 && data[0] == 0x30 {
		return keystorePKCS12
	}
	return keystoreUnknown
}

func parseKeystore(data []byte, password string) (*parsedKeystore, error) {
	switch detectKeystoreFormat(data) {
	case keystoreJKS:
		return parseJKS(data, password)
	case keystorePKCS12:
		return parsePKCS12(data, password)
	}
	return nil, errKeystoreFormat
}

// checkReplacedCertificates rejects a retained entry whose certificate was
// replaced in place. The writers keep the encoded entry, so the replacement
// would be lost. Clearing the entry and adding a new one replaces it.
func (k *parsedKeystore) checkReplacedCertificates() error {
	for _, e := range k.entries {
		if e.raw == nil || e.cert == nil || e.origCert == nil {
			continue
		}
		if !bytes.Equal(e.cert.Raw, e.origCert.Raw) {
			return fmt.Errorf("certificate of keystore entry %q was replaced in place; clear the entry and add a new one instead", e.alias)
		}
	}
	return nil
}

func (k *parsedKeystore) encode(password string) ([]byte, error) {
	if err := k.checkReplacedCertificates(); err != nil {
		return nil, err
	}
	switch k.format {
	case keystoreJKS:
		return encodeJKS(k, password)
	case keystorePKCS12:
		return encodePKCS12(k, password)
	}
	return nil, errKeystoreFormat
}

func (k *parsedKeystore) certificates() []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(k.entries))
	for _, e := range k.entries {
		out = append(out, e.cert)
	}
	return out
}

// ---------------------------------------------------------------- JKS

const (
	jksTagPrivateKey  = 1
	jksTagTrustedCert = 2
)

type jksReader struct {
	b   []byte
	off int
}

func (r *jksReader) need(n int) error {
	// Compare against the remaining bytes instead of r.off+n, which can
	// overflow on 32-bit builds for a declared length near 2^31.
	if n < 0 || n > len(r.b)-r.off {
		return errors.New("truncated JKS keystore")
	}
	return nil
}

func (r *jksReader) u16() (int, error) {
	if err := r.need(2); err != nil {
		return 0, err
	}
	v := int(binary.BigEndian.Uint16(r.b[r.off:]))
	r.off += 2
	return v, nil
}

func (r *jksReader) u32() (uint32, error) {
	if err := r.need(4); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v, nil
}

func (r *jksReader) bytes(n int) ([]byte, error) {
	if err := r.need(n); err != nil {
		return nil, err
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, nil
}

func (r *jksReader) utf() (string, error) {
	n, err := r.u16()
	if err != nil {
		return "", err
	}
	b, err := r.bytes(n)
	if err != nil {
		return "", err
	}
	return decodeJKSModifiedUTF8(b)
}

// decodeJKSModifiedUTF8 decodes Java modified UTF-8, the encoding JKS uses
// for strings: U+0000 is C0 80, and supplementary characters are written as
// a surrogate pair with each surrogate in three bytes.
func decodeJKSModifiedUTF8(b []byte) (string, error) {
	bad := errors.New("invalid modified UTF-8 in JKS keystore")
	units := make([]uint16, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c >= 0x01 && c <= 0x7f:
			units = append(units, uint16(c))
			i++
		case c&0xe0 == 0xc0:
			if i+1 >= len(b) || b[i+1]&0xc0 != 0x80 {
				return "", bad
			}
			u := uint16(c&0x1f)<<6 | uint16(b[i+1]&0x3f)
			if u != 0 && u < 0x80 {
				return "", bad
			}
			units = append(units, u)
			i += 2
		case c&0xf0 == 0xe0:
			if i+2 >= len(b) || b[i+1]&0xc0 != 0x80 || b[i+2]&0xc0 != 0x80 {
				return "", bad
			}
			u := uint16(c&0x0f)<<12 | uint16(b[i+1]&0x3f)<<6 | uint16(b[i+2]&0x3f)
			if u < 0x800 {
				return "", bad
			}
			units = append(units, u)
			i += 3
		default:
			// 0x00, four-byte sequences, and stray continuation bytes are
			// not valid modified UTF-8.
			return "", bad
		}
	}
	return string(utf16.Decode(units)), nil
}

// appendJKSModifiedUTF8Unit appends one UTF-16 code unit in modified UTF-8.
func appendJKSModifiedUTF8Unit(out []byte, c uint16) []byte {
	switch {
	case c >= 0x0001 && c <= 0x007f:
		return append(out, byte(c))
	case c <= 0x07ff:
		return append(out, byte(0xc0|c>>6), byte(0x80|c&0x3f)) //nolint:gosec // modified UTF-8 prefix bits
	default:
		return append(out, byte(0xe0|c>>12), byte(0x80|(c>>6)&0x3f), byte(0x80|c&0x3f)) //nolint:gosec // modified UTF-8 prefix bits
	}
}

// jksPasswordBytes encodes the password as UTF-16BE, as JKS does.
func jksPasswordBytes(password string) []byte {
	u := utf16.Encode([]rune(password))
	out := make([]byte, 2*len(u))
	for i, c := range u {
		binary.BigEndian.PutUint16(out[2*i:], c)
	}
	return out
}

func parseJKS(data []byte, password string) (*parsedKeystore, error) {
	r := &jksReader{b: data}
	magic, err := r.u32()
	if err != nil || magic != 0xfeedfeed {
		return nil, errKeystoreFormat
	}
	version, err := r.u32()
	if err != nil {
		return nil, err
	}
	if version != 1 && version != 2 {
		return nil, fmt.Errorf("unsupported JKS version %d", version)
	}
	count, err := r.u32()
	if err != nil {
		return nil, err
	}
	k := &parsedKeystore{format: keystoreJKS, version: version}
	for i := uint32(0); i < count; i++ {
		start := r.off
		tag, err := r.u32()
		if err != nil {
			return nil, err
		}
		alias, err := r.utf()
		if err != nil {
			return nil, err
		}
		ts, err := r.bytes(8)
		if err != nil {
			return nil, err
		}
		switch tag {
		case jksTagTrustedCert:
			certType := "X.509"
			if version == 2 {
				if certType, err = r.utf(); err != nil {
					return nil, err
				}
			}
			n, err := r.u32()
			if err != nil {
				return nil, err
			}
			der, err := r.bytes(int(n))
			if err != nil {
				return nil, err
			}
			if certType != "X.509" {
				return nil, fmt.Errorf("unsupported JKS certificate type %q", certType)
			}
			cert, err := certutil.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("JKS entry %q: %w", alias, err)
			}
			millis := int64(binary.BigEndian.Uint64(ts)) //nolint:gosec // timestamp bits
			k.order = append(k.order, jksSlot{idx: len(k.entries)})
			k.entries = append(k.entries, keystoreEntry{alias: alias, cert: cert, when: time.UnixMilli(millis), raw: data[start:r.off], origCert: cert})
		case jksTagPrivateKey:
			n, err := r.u32()
			if err != nil {
				return nil, err
			}
			if _, err := r.bytes(int(n)); err != nil {
				return nil, err
			}
			chain, err := r.u32()
			if err != nil {
				return nil, err
			}
			for j := uint32(0); j < chain; j++ {
				if version == 2 {
					if _, err := r.utf(); err != nil {
						return nil, err
					}
				}
				n, err := r.u32()
				if err != nil {
					return nil, err
				}
				if _, err := r.bytes(int(n)); err != nil {
					return nil, err
				}
			}
			k.order = append(k.order, jksSlot{other: true, idx: len(k.others)})
			k.others = append(k.others, data[start:r.off])
		default:
			return nil, fmt.Errorf("unsupported JKS entry tag %d", tag)
		}
	}
	if len(data)-r.off != sha1.Size {
		return nil, errors.New("truncated JKS keystore digest")
	}
	h := sha1.New() //nolint:gosec // JKS integrity uses SHA-1 by definition
	h.Write(jksPasswordBytes(password))
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(data[:r.off])
	if !hmac.Equal(h.Sum(nil), data[r.off:]) {
		return nil, errKeystorePassword
	}
	return k, nil
}

// jksUTF encodes s as a JKS modified UTF-8 string with its 2-byte length.
func jksUTF(s string) ([]byte, error) {
	var enc []byte
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return nil, errors.New("JKS string is not valid UTF-8")
		}
		if r > 0xffff {
			r1, r2 := utf16.EncodeRune(r)
			enc = appendJKSModifiedUTF8Unit(enc, uint16(r1)) //nolint:gosec // surrogate fits in 16 bits
			enc = appendJKSModifiedUTF8Unit(enc, uint16(r2)) //nolint:gosec // surrogate fits in 16 bits
		} else {
			enc = appendJKSModifiedUTF8Unit(enc, uint16(r)) //nolint:gosec // BMP rune fits in 16 bits
		}
		i += size
	}
	if len(enc) > math.MaxUint16 {
		return nil, fmt.Errorf("JKS string is %d bytes, maximum is %d", len(enc), math.MaxUint16)
	}
	out := make([]byte, 2, 2+len(enc))
	binary.BigEndian.PutUint16(out, uint16(len(enc))) //nolint:gosec // length checked above
	return append(out, enc...), nil
}

func encodeJKSEntry(e keystoreEntry, version uint32) ([]byte, error) {
	if e.raw != nil {
		return e.raw, nil
	}
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, jksTagTrustedCert)
	// JKS stores aliases in lower case, and keytool looks entries up by the
	// lower-cased alias, so an alias with upper-case letters would be listed
	// in the entry count but reported as missing.
	alias, err := jksUTF(javaLowerCase(e.alias))
	if err != nil {
		return nil, fmt.Errorf("JKS alias %q: %w", e.alias, err)
	}
	out = append(out, alias...)
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, uint64(e.when.UnixMilli())) //nolint:gosec // timestamp bits
	out = append(out, ts...)
	if version == 2 {
		certType, err := jksUTF("X.509")
		if err != nil {
			return nil, err
		}
		out = append(out, certType...)
	}
	n := make([]byte, 4)
	binary.BigEndian.PutUint32(n, uint32(len(e.cert.Raw))) //nolint:gosec // certificate length fits
	out = append(out, n...)
	return append(out, e.cert.Raw...), nil
}

// javaLowerCase lowercases s the way Java's String.toLowerCase(Locale.ENGLISH)
// does, which is how JKS and PKCS#12 look up aliases. Unlike Go's
// strings.ToLower it applies the full lowercase mapping, where U+0130 becomes
// "i" followed by U+0307, and the context-dependent mapping of a final Greek
// capital sigma to U+03C2.
func javaLowerCase(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range runes {
		switch {
		case r == 0x0130:
			b.WriteString("i\u0307")
		case r == 0x03A3 && finalSigma(runes, i):
			b.WriteRune(0x03C2)
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// finalSigma reports whether the capital sigma at index i is final, using the
// rule of Java's String.toLowerCase(Locale.ENGLISH): a sigma is final when it
// follows a cased character and is not followed by one within the same word,
// where words are those of Java's BreakIterator.getWordInstance. For example
// "A\u03a3-A" lowercases to "a\u03c3-a", because the hyphen joins the word.
func finalSigma(runes []rune, i int) bool {
	before := false
	for j := i; j > 0 && wordJoined(runes[j-1], runes[j]); j-- {
		if casedRune(runes[j-1]) {
			before = true
			break
		}
	}
	if !before {
		return false
	}
	for j := i + 1; j < len(runes) && wordJoined(runes[j-1], runes[j]); j++ {
		if casedRune(runes[j]) {
			return false
		}
	}
	return true
}

// wordJoined reports whether Java's word breaker keeps a and b, two adjacent
// characters, in the same word. Both must be characters that can sit inside a
// word, and at least one must be a letter or digit, so that punctuation such
// as "--" still separates words. A combining mark also stays in the same
// word as the character after it, so consecutive combining marks stay
// together and a mark joins following punctuation: "A\u03a3\u0301\u0300B"
// lowercases to "a\u03c3\u0301\u0300b" and "A\u03a3\u0301\u0300-B" to
// "a\u03c3\u0301\u0300-b". A mark after punctuation does not join it, so
// "A\u03a3-\u0301B" lowercases to "a\u03c2-\u0301b".
func wordJoined(a, b rune) bool {
	if !javaWordChar(a) || !javaWordChar(b) {
		return false
	}
	if unicode.IsLetter(a) || unicode.IsDigit(a) || unicode.IsLetter(b) || unicode.IsDigit(b) {
		return true
	}
	return combiningMark(a)
}

// combiningMark reports whether r is a nonspacing or enclosing combining mark.
func combiningMark(r rune) bool {
	return unicode.In(r, unicode.Mn, unicode.Me)
}

// javaWordChar reports whether r can occur inside a word of Java's English
// word breaker, that is, whether "a" + r + "a" is a single word.
func javaWordChar(r rune) bool {
	if r < 0 {
		return false
	}
	lo, hi := 0, len(javaWordCharRanges)
	for lo < hi {
		mid := (lo + hi) / 2
		switch rg := javaWordCharRanges[mid]; {
		case r < rg[0]:
			hi = mid
		case r > rg[1]:
			lo = mid + 1
		default:
			return true
		}
	}
	return false
}

// javaWordCharRanges lists, from JDK 21's BreakIterator.getWordInstance(
// Locale.ENGLISH), the characters c for which "a" + c + "a" is one word.
var javaWordCharRanges = [...][2]rune{
	{0x0022, 0x0022}, {0x0027, 0x0027}, {0x002d, 0x002e}, {0x0030, 0x0039},
	{0x0041, 0x005a}, {0x005f, 0x005f}, {0x0061, 0x007a}, {0x00aa, 0x00aa},
	{0x00ad, 0x00ad}, {0x00b2, 0x00b3}, {0x00b5, 0x00b5}, {0x00b9, 0x00ba},
	{0x00bc, 0x00be}, {0x00c0, 0x00d6}, {0x00d8, 0x00f6}, {0x00f8, 0x02c1},
	{0x02c6, 0x02d1}, {0x02e0, 0x02e4}, {0x02ec, 0x02ec}, {0x02ee, 0x02ee},
	{0x0300, 0x0374}, {0x0376, 0x0377}, {0x037a, 0x037d}, {0x037f, 0x037f},
	{0x0386, 0x0386}, {0x0388, 0x038a}, {0x038c, 0x038c}, {0x038e, 0x03a1},
	{0x03a3, 0x03f5}, {0x03f7, 0x0481}, {0x0483, 0x052f}, {0x0531, 0x0556},
	{0x0559, 0x0559}, {0x0560, 0x0588}, {0x058a, 0x058a}, {0x0591, 0x05bf},
	{0x05c1, 0x05c2}, {0x05c4, 0x05c5}, {0x05c7, 0x05c7}, {0x05d0, 0x05ea},
	{0x05ef, 0x05f2}, {0x0600, 0x0605}, {0x0610, 0x061a}, {0x061c, 0x061c},
	{0x0620, 0x0669}, {0x066e, 0x06d3}, {0x06d5, 0x06dd}, {0x06df, 0x06e8},
	{0x06ea, 0x06fc}, {0x06ff, 0x06ff}, {0x070f, 0x074a}, {0x074d, 0x07b1},
	{0x07c0, 0x07f5}, {0x07fa, 0x07fa}, {0x07fd, 0x07fd}, {0x0800, 0x082d},
	{0x0840, 0x085b}, {0x0860, 0x086a}, {0x0870, 0x0887}, {0x0889, 0x088e},
	{0x0890, 0x0891}, {0x0898, 0x0963}, {0x0966, 0x096f}, {0x0971, 0x0983},
	{0x0985, 0x098c}, {0x098f, 0x0990}, {0x0993, 0x09a8}, {0x09aa, 0x09b0},
	{0x09b2, 0x09b2}, {0x09b6, 0x09b9}, {0x09bc, 0x09c4}, {0x09c7, 0x09c8},
	{0x09cb, 0x09ce}, {0x09d7, 0x09d7}, {0x09dc, 0x09dd}, {0x09df, 0x09e3},
	{0x09e6, 0x09f1}, {0x09f4, 0x09f9}, {0x09fc, 0x09fc}, {0x09fe, 0x09fe},
	{0x0a01, 0x0a03}, {0x0a05, 0x0a0a}, {0x0a0f, 0x0a10}, {0x0a13, 0x0a28},
	{0x0a2a, 0x0a30}, {0x0a32, 0x0a33}, {0x0a35, 0x0a36}, {0x0a38, 0x0a39},
	{0x0a3c, 0x0a3c}, {0x0a3e, 0x0a42}, {0x0a47, 0x0a48}, {0x0a4b, 0x0a4d},
	{0x0a51, 0x0a51}, {0x0a59, 0x0a5c}, {0x0a5e, 0x0a5e}, {0x0a66, 0x0a75},
	{0x0a81, 0x0a83}, {0x0a85, 0x0a8d}, {0x0a8f, 0x0a91}, {0x0a93, 0x0aa8},
	{0x0aaa, 0x0ab0}, {0x0ab2, 0x0ab3}, {0x0ab5, 0x0ab9}, {0x0abc, 0x0ac5},
	{0x0ac7, 0x0ac9}, {0x0acb, 0x0acd}, {0x0ad0, 0x0ad0}, {0x0ae0, 0x0ae3},
	{0x0ae6, 0x0aef}, {0x0af9, 0x0aff}, {0x0b01, 0x0b03}, {0x0b05, 0x0b0c},
	{0x0b0f, 0x0b10}, {0x0b13, 0x0b28}, {0x0b2a, 0x0b30}, {0x0b32, 0x0b33},
	{0x0b35, 0x0b39}, {0x0b3c, 0x0b44}, {0x0b47, 0x0b48}, {0x0b4b, 0x0b4d},
	{0x0b55, 0x0b57}, {0x0b5c, 0x0b5d}, {0x0b5f, 0x0b63}, {0x0b66, 0x0b6f},
	{0x0b71, 0x0b77}, {0x0b82, 0x0b83}, {0x0b85, 0x0b8a}, {0x0b8e, 0x0b90},
	{0x0b92, 0x0b95}, {0x0b99, 0x0b9a}, {0x0b9c, 0x0b9c}, {0x0b9e, 0x0b9f},
	{0x0ba3, 0x0ba4}, {0x0ba8, 0x0baa}, {0x0bae, 0x0bb9}, {0x0bbe, 0x0bc2},
	{0x0bc6, 0x0bc8}, {0x0bca, 0x0bcd}, {0x0bd0, 0x0bd0}, {0x0bd7, 0x0bd7},
	{0x0be6, 0x0bf2}, {0x0c00, 0x0c0c}, {0x0c0e, 0x0c10}, {0x0c12, 0x0c28},
	{0x0c2a, 0x0c39}, {0x0c3c, 0x0c44}, {0x0c46, 0x0c48}, {0x0c4a, 0x0c4d},
	{0x0c55, 0x0c56}, {0x0c58, 0x0c5a}, {0x0c5d, 0x0c5d}, {0x0c60, 0x0c63},
	{0x0c66, 0x0c6f}, {0x0c78, 0x0c7e}, {0x0c80, 0x0c83}, {0x0c85, 0x0c8c},
	{0x0c8e, 0x0c90}, {0x0c92, 0x0ca8}, {0x0caa, 0x0cb3}, {0x0cb5, 0x0cb9},
	{0x0cbc, 0x0cc4}, {0x0cc6, 0x0cc8}, {0x0cca, 0x0ccd}, {0x0cd5, 0x0cd6},
	{0x0cdd, 0x0cde}, {0x0ce0, 0x0ce3}, {0x0ce6, 0x0cef}, {0x0cf1, 0x0cf3},
	{0x0d00, 0x0d0c}, {0x0d0e, 0x0d10}, {0x0d12, 0x0d44}, {0x0d46, 0x0d48},
	{0x0d4a, 0x0d4e}, {0x0d54, 0x0d63}, {0x0d66, 0x0d78}, {0x0d7a, 0x0d7f},
	{0x0d81, 0x0d83}, {0x0d85, 0x0d96}, {0x0d9a, 0x0db1}, {0x0db3, 0x0dbb},
	{0x0dbd, 0x0dbd}, {0x0dc0, 0x0dc6}, {0x0dca, 0x0dca}, {0x0dcf, 0x0dd4},
	{0x0dd6, 0x0dd6}, {0x0dd8, 0x0ddf}, {0x0de6, 0x0def}, {0x0df2, 0x0df3},
	{0x0e01, 0x0e3a}, {0x0e40, 0x0e4e}, {0x0e50, 0x0e59}, {0x0e81, 0x0e82},
	{0x0e84, 0x0e84}, {0x0e86, 0x0e8a}, {0x0e8c, 0x0ea3}, {0x0ea5, 0x0ea5},
	{0x0ea7, 0x0ebd}, {0x0ec0, 0x0ec4}, {0x0ec6, 0x0ec6}, {0x0ec8, 0x0ece},
	{0x0ed0, 0x0ed9}, {0x0edc, 0x0edf}, {0x0f00, 0x0f00}, {0x0f18, 0x0f19},
	{0x0f20, 0x0f33}, {0x0f35, 0x0f35}, {0x0f37, 0x0f37}, {0x0f39, 0x0f39},
	{0x0f3e, 0x0f47}, {0x0f49, 0x0f6c}, {0x0f71, 0x0f84}, {0x0f86, 0x0f97},
	{0x0f99, 0x0fbc}, {0x0fc6, 0x0fc6}, {0x1000, 0x1049}, {0x1050, 0x109d},
	{0x10a0, 0x10c5}, {0x10c7, 0x10c7}, {0x10cd, 0x10cd}, {0x10d0, 0x10fa},
	{0x10fc, 0x1248}, {0x124a, 0x124d}, {0x1250, 0x1256}, {0x1258, 0x1258},
	{0x125a, 0x125d}, {0x1260, 0x1288}, {0x128a, 0x128d}, {0x1290, 0x12b0},
	{0x12b2, 0x12b5}, {0x12b8, 0x12be}, {0x12c0, 0x12c0}, {0x12c2, 0x12c5},
	{0x12c8, 0x12d6}, {0x12d8, 0x1310}, {0x1312, 0x1315}, {0x1318, 0x135a},
	{0x135d, 0x135f}, {0x1369, 0x137c}, {0x1380, 0x138f}, {0x13a0, 0x13f5},
	{0x13f8, 0x13fd}, {0x1400, 0x166c}, {0x166f, 0x167f}, {0x1681, 0x169a},
	{0x16a0, 0x16ea}, {0x16ee, 0x16f8}, {0x1700, 0x1715}, {0x171f, 0x1734},
	{0x1740, 0x1753}, {0x1760, 0x176c}, {0x176e, 0x1770}, {0x1772, 0x1773},
	{0x1780, 0x17d3}, {0x17d7, 0x17d7}, {0x17dc, 0x17dd}, {0x17e0, 0x17e9},
	{0x17f0, 0x17f9}, {0x1806, 0x1806}, {0x180b, 0x1819}, {0x1820, 0x1878},
	{0x1880, 0x18aa}, {0x18b0, 0x18f5}, {0x1900, 0x191e}, {0x1920, 0x192b},
	{0x1930, 0x193b}, {0x1946, 0x196d}, {0x1970, 0x1974}, {0x1980, 0x19ab},
	{0x19b0, 0x19c9}, {0x19d0, 0x19da}, {0x1a00, 0x1a1b}, {0x1a20, 0x1a5e},
	{0x1a60, 0x1a7c}, {0x1a7f, 0x1a89}, {0x1a90, 0x1a99}, {0x1aa7, 0x1aa7},
	{0x1ab0, 0x1ace}, {0x1b00, 0x1b4c}, {0x1b50, 0x1b59}, {0x1b6b, 0x1b73},
	{0x1b80, 0x1bf3}, {0x1c00, 0x1c37}, {0x1c40, 0x1c49}, {0x1c4d, 0x1c7d},
	{0x1c80, 0x1c88}, {0x1c90, 0x1cba}, {0x1cbd, 0x1cbf}, {0x1cd0, 0x1cd2},
	{0x1cd4, 0x1cfa}, {0x1d00, 0x1f15}, {0x1f18, 0x1f1d}, {0x1f20, 0x1f45},
	{0x1f48, 0x1f4d}, {0x1f50, 0x1f57}, {0x1f59, 0x1f59}, {0x1f5b, 0x1f5b},
	{0x1f5d, 0x1f5d}, {0x1f5f, 0x1f7d}, {0x1f80, 0x1fb4}, {0x1fb6, 0x1fbc},
	{0x1fbe, 0x1fbe}, {0x1fc2, 0x1fc4}, {0x1fc6, 0x1fcc}, {0x1fd0, 0x1fd3},
	{0x1fd6, 0x1fdb}, {0x1fe0, 0x1fec}, {0x1ff2, 0x1ff4}, {0x1ff6, 0x1ffc},
	{0x200b, 0x2015}, {0x2027, 0x2027}, {0x202a, 0x202e}, {0x203f, 0x2040},
	{0x2054, 0x2054}, {0x2060, 0x2064}, {0x2066, 0x2071}, {0x2074, 0x2079},
	{0x207f, 0x2089}, {0x2090, 0x209c}, {0x20d0, 0x20f0}, {0x2102, 0x2102},
	{0x2107, 0x2107}, {0x210a, 0x2113}, {0x2115, 0x2115}, {0x2119, 0x211d},
	{0x2124, 0x2124}, {0x2126, 0x2126}, {0x2128, 0x2128}, {0x212a, 0x212d},
	{0x212f, 0x2139}, {0x213c, 0x213f}, {0x2145, 0x2149}, {0x214e, 0x214e},
	{0x2150, 0x2189}, {0x2460, 0x249b}, {0x24ea, 0x24ff}, {0x2776, 0x2793},
	{0x2c00, 0x2ce4}, {0x2ceb, 0x2cf3}, {0x2cfd, 0x2cfd}, {0x2d00, 0x2d25},
	{0x2d27, 0x2d27}, {0x2d2d, 0x2d2d}, {0x2d30, 0x2d67}, {0x2d6f, 0x2d6f},
	{0x2d7f, 0x2d96}, {0x2da0, 0x2da6}, {0x2da8, 0x2dae}, {0x2db0, 0x2db6},
	{0x2db8, 0x2dbe}, {0x2dc0, 0x2dc6}, {0x2dc8, 0x2dce}, {0x2dd0, 0x2dd6},
	{0x2dd8, 0x2dde}, {0x2de0, 0x2dff}, {0x2e17, 0x2e17}, {0x2e1a, 0x2e1a},
	{0x2e2f, 0x2e2f}, {0x2e3a, 0x2e3b}, {0x2e40, 0x2e40}, {0x2e5d, 0x2e5d},
	{0x3006, 0x3007}, {0x301c, 0x301c}, {0x3021, 0x3035}, {0x3038, 0x303c},
	{0x3095, 0x3096}, {0x3099, 0x309a}, {0x309f, 0x30a0}, {0x30ff, 0x30ff},
	{0x3105, 0x312f}, {0x3131, 0x318e}, {0x3192, 0x3195}, {0x31a0, 0x31bf},
	{0x31f0, 0x31ff}, {0x3220, 0x3229}, {0x3248, 0x324f}, {0x3251, 0x325f},
	{0x3280, 0x3289}, {0x32b1, 0x32bf}, {0x3400, 0x4dbf}, {0x9fa6, 0xa48c},
	{0xa4d0, 0xa4fd}, {0xa500, 0xa60c}, {0xa610, 0xa62b}, {0xa640, 0xa672},
	{0xa674, 0xa67d}, {0xa67f, 0xa6f1}, {0xa717, 0xa71f}, {0xa722, 0xa788},
	{0xa78b, 0xa7ca}, {0xa7d0, 0xa7d1}, {0xa7d3, 0xa7d3}, {0xa7d5, 0xa7d9},
	{0xa7f2, 0xa827}, {0xa82c, 0xa82c}, {0xa830, 0xa835}, {0xa840, 0xa873},
	{0xa880, 0xa8c5}, {0xa8d0, 0xa8d9}, {0xa8e0, 0xa8f7}, {0xa8fb, 0xa8fb},
	{0xa8fd, 0xa92d}, {0xa930, 0xa953}, {0xa960, 0xa97c}, {0xa980, 0xa9c0},
	{0xa9cf, 0xa9d9}, {0xa9e0, 0xa9fe}, {0xaa00, 0xaa36}, {0xaa40, 0xaa4d},
	{0xaa50, 0xaa59}, {0xaa60, 0xaa76}, {0xaa7a, 0xaac2}, {0xaadb, 0xaadd},
	{0xaae0, 0xaaef}, {0xaaf2, 0xaaf6}, {0xab01, 0xab06}, {0xab09, 0xab0e},
	{0xab11, 0xab16}, {0xab20, 0xab26}, {0xab28, 0xab2e}, {0xab30, 0xab5a},
	{0xab5c, 0xab69}, {0xab70, 0xabea}, {0xabec, 0xabed}, {0xabf0, 0xabf9},
	{0xac00, 0xd7a3}, {0xd7b0, 0xd7c6}, {0xd7cb, 0xd7fb}, {0xfa2e, 0xfa6d},
	{0xfa70, 0xfad9}, {0xfb00, 0xfb06}, {0xfb13, 0xfb17}, {0xfb1d, 0xfb28},
	{0xfb2a, 0xfb36}, {0xfb38, 0xfb3c}, {0xfb3e, 0xfb3e}, {0xfb40, 0xfb41},
	{0xfb43, 0xfb44}, {0xfb46, 0xfbb1}, {0xfbd3, 0xfd3d}, {0xfd50, 0xfd8f},
	{0xfd92, 0xfdc7}, {0xfdf0, 0xfdfb}, {0xfe00, 0xfe0f}, {0xfe20, 0xfe2f},
	{0xfe31, 0xfe34}, {0xfe4d, 0xfe4f}, {0xfe58, 0xfe58}, {0xfe63, 0xfe63},
	{0xfe70, 0xfe74}, {0xfe76, 0xfefc}, {0xfeff, 0xfeff}, {0xff0d, 0xff0d},
	{0xff10, 0xff19}, {0xff21, 0xff3a}, {0xff3f, 0xff3f}, {0xff41, 0xff5a},
	{0xff66, 0xffbe}, {0xffc2, 0xffc7}, {0xffca, 0xffcf}, {0xffd2, 0xffd7},
	{0xffda, 0xffdc}, {0xfff9, 0xfffb}, {0x10000, 0x1000b}, {0x1000d, 0x10026},
	{0x10028, 0x1003a}, {0x1003c, 0x1003d}, {0x1003f, 0x1004d},
	{0x10050, 0x1005d}, {0x10080, 0x100fa}, {0x10107, 0x10133},
	{0x10140, 0x10178}, {0x1018a, 0x1018b}, {0x101fd, 0x101fd},
	{0x10280, 0x1029c}, {0x102a0, 0x102d0}, {0x102e0, 0x102fb},
	{0x10300, 0x10323}, {0x1032d, 0x1034a}, {0x10350, 0x1037a},
	{0x10380, 0x1039d}, {0x103a0, 0x103c3}, {0x103c8, 0x103cf},
	{0x103d1, 0x103d5}, {0x10400, 0x1049d}, {0x104a0, 0x104a9},
	{0x104b0, 0x104d3}, {0x104d8, 0x104fb}, {0x10500, 0x10527},
	{0x10530, 0x10563}, {0x10570, 0x1057a}, {0x1057c, 0x1058a},
	{0x1058c, 0x10592}, {0x10594, 0x10595}, {0x10597, 0x105a1},
	{0x105a3, 0x105b1}, {0x105b3, 0x105b9}, {0x105bb, 0x105bc},
	{0x10600, 0x10736}, {0x10740, 0x10755}, {0x10760, 0x10767},
	{0x10780, 0x10785}, {0x10787, 0x107b0}, {0x107b2, 0x107ba},
	{0x10800, 0x10805}, {0x10808, 0x10808}, {0x1080a, 0x10835},
	{0x10837, 0x10838}, {0x1083c, 0x1083c}, {0x1083f, 0x10855},
	{0x10858, 0x10876}, {0x10879, 0x1089e}, {0x108a7, 0x108af},
	{0x108e0, 0x108f2}, {0x108f4, 0x108f5}, {0x108fb, 0x1091b},
	{0x10920, 0x10939}, {0x10980, 0x109b7}, {0x109bc, 0x109cf},
	{0x109d2, 0x10a03}, {0x10a05, 0x10a06}, {0x10a0c, 0x10a13},
	{0x10a15, 0x10a17}, {0x10a19, 0x10a35}, {0x10a38, 0x10a3a},
	{0x10a3f, 0x10a48}, {0x10a60, 0x10a7e}, {0x10a80, 0x10a9f},
	{0x10ac0, 0x10ac7}, {0x10ac9, 0x10ae6}, {0x10aeb, 0x10aef},
	{0x10b00, 0x10b35}, {0x10b40, 0x10b55}, {0x10b58, 0x10b72},
	{0x10b78, 0x10b91}, {0x10ba9, 0x10baf}, {0x10c00, 0x10c48},
	{0x10c80, 0x10cb2}, {0x10cc0, 0x10cf2}, {0x10cfa, 0x10d27},
	{0x10d30, 0x10d39}, {0x10e60, 0x10e7e}, {0x10e80, 0x10ea9},
	{0x10eab, 0x10ead}, {0x10eb0, 0x10eb1}, {0x10efd, 0x10f27},
	{0x10f30, 0x10f54}, {0x10f70, 0x10f85}, {0x10fb0, 0x10fcb},
	{0x10fe0, 0x10ff6}, {0x11000, 0x11046}, {0x11052, 0x11075},
	{0x1107f, 0x110ba}, {0x110c2, 0x110c2}, {0x110d0, 0x110e8},
	{0x110f0, 0x110f9}, {0x11100, 0x11134}, {0x11136, 0x1113f},
	{0x11144, 0x11147}, {0x11150, 0x11173}, {0x11176, 0x11176},
	{0x11180, 0x111c4}, {0x111c9, 0x111cc}, {0x111ce, 0x111da},
	{0x111dc, 0x111dc}, {0x111e1, 0x111f4}, {0x11200, 0x11211},
	{0x11213, 0x11237}, {0x1123e, 0x11241}, {0x11280, 0x11286},
	{0x11288, 0x11288}, {0x1128a, 0x1128d}, {0x1128f, 0x1129d},
	{0x1129f, 0x112a8}, {0x112b0, 0x112ea}, {0x112f0, 0x112f9},
	{0x11300, 0x11303}, {0x11305, 0x1130c}, {0x1130f, 0x11310},
	{0x11313, 0x11328}, {0x1132a, 0x11330}, {0x11332, 0x11333},
	{0x11335, 0x11339}, {0x1133b, 0x11344}, {0x11347, 0x11348},
	{0x1134b, 0x1134d}, {0x11350, 0x11350}, {0x11357, 0x11357},
	{0x1135d, 0x11363}, {0x11366, 0x1136c}, {0x11370, 0x11374},
	{0x11400, 0x1144a}, {0x11450, 0x11459}, {0x1145e, 0x11461},
	{0x11480, 0x114c5}, {0x114c7, 0x114c7}, {0x114d0, 0x114d9},
	{0x11580, 0x115b5}, {0x115b8, 0x115c0}, {0x115d8, 0x115dd},
	{0x11600, 0x11640}, {0x11644, 0x11644}, {0x11650, 0x11659},
	{0x11680, 0x116b8}, {0x116c0, 0x116c9}, {0x11700, 0x1171a},
	{0x1171d, 0x1172b}, {0x11730, 0x1173b}, {0x11740, 0x11746},
	{0x11800, 0x1183a}, {0x118a0, 0x118f2}, {0x118ff, 0x11906},
	{0x11909, 0x11909}, {0x1190c, 0x11913}, {0x11915, 0x11916},
	{0x11918, 0x11935}, {0x11937, 0x11938}, {0x1193b, 0x11943},
	{0x11950, 0x11959}, {0x119a0, 0x119a7}, {0x119aa, 0x119d7},
	{0x119da, 0x119e1}, {0x119e3, 0x119e4}, {0x11a00, 0x11a3e},
	{0x11a47, 0x11a47}, {0x11a50, 0x11a99}, {0x11a9d, 0x11a9d},
	{0x11ab0, 0x11af8}, {0x11c00, 0x11c08}, {0x11c0a, 0x11c36},
	{0x11c38, 0x11c40}, {0x11c50, 0x11c6c}, {0x11c72, 0x11c8f},
	{0x11c92, 0x11ca7}, {0x11ca9, 0x11cb6}, {0x11d00, 0x11d06},
	{0x11d08, 0x11d09}, {0x11d0b, 0x11d36}, {0x11d3a, 0x11d3a},
	{0x11d3c, 0x11d3d}, {0x11d3f, 0x11d47}, {0x11d50, 0x11d59},
	{0x11d60, 0x11d65}, {0x11d67, 0x11d68}, {0x11d6a, 0x11d8e},
	{0x11d90, 0x11d91}, {0x11d93, 0x11d98}, {0x11da0, 0x11da9},
	{0x11ee0, 0x11ef6}, {0x11f00, 0x11f10}, {0x11f12, 0x11f3a},
	{0x11f3e, 0x11f42}, {0x11f50, 0x11f59}, {0x11fb0, 0x11fb0},
	{0x11fc0, 0x11fd4}, {0x12000, 0x12399}, {0x12400, 0x1246e},
	{0x12480, 0x12543}, {0x12f90, 0x12ff0}, {0x13000, 0x1343e},
	{0x13440, 0x13455}, {0x14400, 0x14646}, {0x16800, 0x16a38},
	{0x16a40, 0x16a5e}, {0x16a60, 0x16a69}, {0x16a70, 0x16abe},
	{0x16ac0, 0x16ac9}, {0x16ad0, 0x16aed}, {0x16af0, 0x16af4},
	{0x16b00, 0x16b36}, {0x16b40, 0x16b43}, {0x16b50, 0x16b59},
	{0x16b5b, 0x16b61}, {0x16b63, 0x16b77}, {0x16b7d, 0x16b8f},
	{0x16e40, 0x16e96}, {0x16f00, 0x16f4a}, {0x16f4f, 0x16f87},
	{0x16f8f, 0x16f9f}, {0x16fe0, 0x16fe1}, {0x16fe3, 0x16fe4},
	{0x16ff0, 0x16ff1}, {0x17000, 0x187f7}, {0x18800, 0x18d08},
	{0x1aff0, 0x1aff3}, {0x1aff5, 0x1affb}, {0x1affd, 0x1affe},
	{0x1b000, 0x1b122}, {0x1b132, 0x1b132}, {0x1b150, 0x1b152},
	{0x1b155, 0x1b155}, {0x1b164, 0x1b167}, {0x1b170, 0x1b2fb},
	{0x1bc00, 0x1bc6a}, {0x1bc70, 0x1bc7c}, {0x1bc80, 0x1bc88},
	{0x1bc90, 0x1bc99}, {0x1bc9d, 0x1bc9e}, {0x1bca0, 0x1bca2},
	{0x1cf00, 0x1cf2d}, {0x1cf30, 0x1cf46}, {0x1d165, 0x1d169},
	{0x1d16d, 0x1d179}, {0x1d17b, 0x1d182}, {0x1d185, 0x1d18b},
	{0x1d1aa, 0x1d1ad}, {0x1d242, 0x1d244}, {0x1d2c0, 0x1d2d3},
	{0x1d2e0, 0x1d2f3}, {0x1d360, 0x1d378}, {0x1d400, 0x1d454},
	{0x1d456, 0x1d49c}, {0x1d49e, 0x1d49f}, {0x1d4a2, 0x1d4a2},
	{0x1d4a5, 0x1d4a6}, {0x1d4a9, 0x1d4ac}, {0x1d4ae, 0x1d4b9},
	{0x1d4bb, 0x1d4bb}, {0x1d4bd, 0x1d4c3}, {0x1d4c5, 0x1d505},
	{0x1d507, 0x1d50a}, {0x1d50d, 0x1d514}, {0x1d516, 0x1d51c},
	{0x1d51e, 0x1d539}, {0x1d53b, 0x1d53e}, {0x1d540, 0x1d544},
	{0x1d546, 0x1d546}, {0x1d54a, 0x1d550}, {0x1d552, 0x1d6a5},
	{0x1d6a8, 0x1d6c0}, {0x1d6c2, 0x1d6da}, {0x1d6dc, 0x1d6fa},
	{0x1d6fc, 0x1d714}, {0x1d716, 0x1d734}, {0x1d736, 0x1d74e},
	{0x1d750, 0x1d76e}, {0x1d770, 0x1d788}, {0x1d78a, 0x1d7a8},
	{0x1d7aa, 0x1d7c2}, {0x1d7c4, 0x1d7cb}, {0x1d7ce, 0x1d7ff},
	{0x1da00, 0x1da36}, {0x1da3b, 0x1da6c}, {0x1da75, 0x1da75},
	{0x1da84, 0x1da84}, {0x1da9b, 0x1da9f}, {0x1daa1, 0x1daaf},
	{0x1df00, 0x1df1e}, {0x1df25, 0x1df2a}, {0x1e000, 0x1e006},
	{0x1e008, 0x1e018}, {0x1e01b, 0x1e021}, {0x1e023, 0x1e024},
	{0x1e026, 0x1e02a}, {0x1e030, 0x1e06d}, {0x1e08f, 0x1e08f},
	{0x1e100, 0x1e12c}, {0x1e130, 0x1e13d}, {0x1e140, 0x1e149},
	{0x1e14e, 0x1e14e}, {0x1e290, 0x1e2ae}, {0x1e2c0, 0x1e2f9},
	{0x1e4d0, 0x1e4f9}, {0x1e7e0, 0x1e7e6}, {0x1e7e8, 0x1e7eb},
	{0x1e7ed, 0x1e7ee}, {0x1e7f0, 0x1e7fe}, {0x1e800, 0x1e8c4},
	{0x1e8c7, 0x1e8d6}, {0x1e900, 0x1e94b}, {0x1e950, 0x1e959},
	{0x1ec71, 0x1ecab}, {0x1ecad, 0x1ecaf}, {0x1ecb1, 0x1ecb4},
	{0x1ed01, 0x1ed2d}, {0x1ed2f, 0x1ed3d}, {0x1ee00, 0x1ee03},
	{0x1ee05, 0x1ee1f}, {0x1ee21, 0x1ee22}, {0x1ee24, 0x1ee24},
	{0x1ee27, 0x1ee27}, {0x1ee29, 0x1ee32}, {0x1ee34, 0x1ee37},
	{0x1ee39, 0x1ee39}, {0x1ee3b, 0x1ee3b}, {0x1ee42, 0x1ee42},
	{0x1ee47, 0x1ee47}, {0x1ee49, 0x1ee49}, {0x1ee4b, 0x1ee4b},
	{0x1ee4d, 0x1ee4f}, {0x1ee51, 0x1ee52}, {0x1ee54, 0x1ee54},
	{0x1ee57, 0x1ee57}, {0x1ee59, 0x1ee59}, {0x1ee5b, 0x1ee5b},
	{0x1ee5d, 0x1ee5d}, {0x1ee5f, 0x1ee5f}, {0x1ee61, 0x1ee62},
	{0x1ee64, 0x1ee64}, {0x1ee67, 0x1ee6a}, {0x1ee6c, 0x1ee72},
	{0x1ee74, 0x1ee77}, {0x1ee79, 0x1ee7c}, {0x1ee7e, 0x1ee7e},
	{0x1ee80, 0x1ee89}, {0x1ee8b, 0x1ee9b}, {0x1eea1, 0x1eea3},
	{0x1eea5, 0x1eea9}, {0x1eeab, 0x1eebb}, {0x1f100, 0x1f10c},
	{0x1fbf0, 0x1fbf9}, {0x20000, 0x2ebe0}, {0x2f800, 0x323af},
	{0xe0020, 0xe007e}, {0xe0100, 0xe01ef},
}

func casedRune(r rune) bool {
	return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r) ||
		unicode.Is(unicode.Other_Uppercase, r) || unicode.Is(unicode.Other_Lowercase, r)
}

// jksOtherAlias reads the alias of a preserved non-certificate JKS entry.
// The alias is a modified UTF-8 string right after the 4-byte entry tag, so
// it can be read without decrypting the entry's key.
func jksOtherAlias(raw []byte) (string, error) {
	r := &jksReader{b: raw}
	if _, err := r.u32(); err != nil {
		return "", err
	}
	return r.utf()
}

// checkJKSAliases rejects a keystore in which two written entries share an
// alias after Java's lower-casing, counting preserved private-key entries.
// Java looks entries up by alias, so it could not address both entries.
func checkJKSAliases(k *parsedKeystore) error {
	seen := map[string]string{}
	add := func(alias string) error {
		// JKS entries always carry an alias, so an empty alias counts too.
		key := javaLowerCase(alias)
		if prev, ok := seen[key]; ok {
			return fmt.Errorf("JKS alias %q is already used by entry %q", alias, prev)
		}
		seen[key] = alias
		return nil
	}
	for _, raw := range k.others {
		alias, err := jksOtherAlias(raw)
		if err != nil {
			return fmt.Errorf("JKS private-key entry alias: %w", err)
		}
		if err := add(alias); err != nil {
			return err
		}
	}
	for _, e := range k.entries {
		if e.cert == nil {
			continue
		}
		if err := add(e.alias); err != nil {
			return err
		}
	}
	return nil
}

func encodeJKS(k *parsedKeystore, password string) ([]byte, error) {
	version := k.version
	if version == 0 {
		version = 2
	}
	if err := checkJKSAliases(k); err != nil {
		return nil, err
	}
	out := make([]byte, 12)
	binary.BigEndian.PutUint32(out, 0xfeedfeed)
	binary.BigEndian.PutUint32(out[4:], version)
	total := len(k.others)
	for _, e := range k.entries {
		if e.cert != nil {
			total++
		}
	}
	binary.BigEndian.PutUint32(out[8:], uint32(total)) //nolint:gosec // entry count fits
	written := map[int]bool{}
	removedEntries := map[int]bool{}
	for i, e := range k.entries {
		if e.cert == nil {
			removedEntries[i] = true
		}
	}
	for _, slot := range k.order {
		if slot.other {
			out = append(out, k.others[slot.idx]...)
			continue
		}
		if slot.idx >= len(k.entries) || removedEntries[slot.idx] {
			continue
		}
		entry, err := encodeJKSEntry(k.entries[slot.idx], version)
		if err != nil {
			return nil, err
		}
		out = append(out, entry...)
		written[slot.idx] = true
	}
	// New entries go at the end.
	for i, e := range k.entries {
		if !written[i] && e.cert != nil {
			entry, err := encodeJKSEntry(e, version)
			if err != nil {
				return nil, err
			}
			out = append(out, entry...)
		}
	}
	h := sha1.New() //nolint:gosec // JKS integrity uses SHA-1 by definition
	h.Write(jksPasswordBytes(password))
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(out)
	return h.Sum(out), nil
}

// ------------------------------------------------------------ PKCS#12

var (
	oidData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidCertBag        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Cert       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidFriendlyName   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidTrustedUsage   = asn1.ObjectIdentifier{2, 16, 840, 1, 113894, 746875, 1, 1}
	oidAnyUsage       = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidKeyBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedKeyBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidSecretBag      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 5}
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidPBES1SHA1DES3  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBES1SHA1RC2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidSHA1           = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

const pkcs12MaxIterations = 1 << 22

type p12ContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type p12PFX struct {
	Version  int
	AuthSafe p12ContentInfo
	MacData  asn1.RawValue `asn1:"optional"`
}

type p12MacData struct {
	Mac struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Digest []byte
	}
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type p12EncryptedData struct {
	Version              int
	EncryptedContentInfo struct {
		ContentType                asn1.ObjectIdentifier
		ContentEncryptionAlgorithm pkixAlgorithm
		EncryptedContent           []byte `asn1:"tag:0,optional"`
	}
}

type pkixAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type p12SafeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue  `asn1:"tag:0,explicit"`
	Attributes []p12Attribute `asn1:"set,optional"`
}

type p12Attribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

// pkcs12Layout records how the original file was laid out so a rewrite
// keeps the same content types and algorithms.
type pkcs12Layout struct {
	contents []p12ContentInfo // authenticated safe items, decrypted data stored separately
	plain    [][]byte         // decrypted SafeContents for each item
	bags     []p12RawBag      // all bags in order, with item index
	macAlg   asn1.ObjectIdentifier
	macSet   bool
}

type p12RawBag struct {
	item int
	raw  asn1.RawValue
	cert bool
	// modeled is set when the bag became a trusted certificate entry, so a
	// rewrite drops it only if that entry was removed. Certificate bags the
	// parser did not model (non-X.509 or untrusted chain bags) are kept.
	modeled bool
}

func bmpPassword(password string) []byte {
	u := utf16.Encode([]rune(password))
	out := make([]byte, 0, 2*len(u)+2)
	for _, c := range u {
		out = append(out, byte(c>>8), byte(c)) //nolint:gosec // UTF-16 code units split into bytes
	}
	return append(out, 0, 0)
}

func hashForOID(oid asn1.ObjectIdentifier) (func() hash.Hash, bool) {
	switch {
	case oid.Equal(oidSHA1):
		return sha1.New, true //nolint:gosec // legacy PKCS#12 MAC
	case oid.Equal(oidSHA256):
		return sha256.New, true
	case oid.Equal(oidSHA384):
		return sha512.New384, true
	case oid.Equal(oidSHA512):
		return sha512.New, true
	}
	return nil, false
}

// pkcs12KDF is the PKCS #12 key derivation function (RFC 7292 appendix B).
func pkcs12KDF(newHash func() hash.Hash, password, salt []byte, iterations, id, n int) []byte {
	h := newHash()
	u := h.Size()
	v := h.BlockSize()
	repeat := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		out := make([]byte, v*((len(b)+v-1)/v))
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	D := make([]byte, v)
	for i := range D {
		D[i] = byte(id) //nolint:gosec // KDF block id is 1, 2, or 3
	}
	S := repeat(salt)
	P := repeat(password)
	I := append(append([]byte{}, S...), P...)
	var out []byte
	for len(out) < n {
		h.Reset()
		h.Write(D)
		h.Write(I)
		A := h.Sum(nil)
		for j := 1; j < iterations; j++ {
			h.Reset()
			h.Write(A)
			A = h.Sum(nil)
		}
		out = append(out, A...)
		if len(out) >= n {
			break
		}
		B := make([]byte, v)
		for i := range B {
			B[i] = A[i%u]
		}
		for j := 0; j < len(I); j += v {
			// RFC 7292 B.2 step 6.C: Ij = (Ij + B + 1) mod 2^(v*8).
			c := 1
			for k := v - 1; k >= 0; k-- {
				c += int(I[j+k]) + int(B[k])
				I[j+k] = byte(c) //nolint:gosec // low byte of the running sum
				c >>= 8
			}
		}
	}
	return out[:n]
}

func pkcs12MAC(newHash func() hash.Hash, password, salt, message []byte, iterations int) []byte {
	h := newHash()
	key := pkcs12KDF(newHash, password, salt, iterations, 3, h.Size())
	m := hmac.New(newHash, key)
	m.Write(message)
	return m.Sum(nil)
}

func pkcs12PBKDF2(newHash func() hash.Hash, password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(newHash, password)
	var out []byte
	for block := 1; len(out) < keyLen; block++ {
		prf.Reset()
		prf.Write(salt)
		var idx [4]byte
		binary.BigEndian.PutUint32(idx[:], uint32(block)) //nolint:gosec // block counter
		prf.Write(idx[:])
		u := prf.Sum(nil)
		t := append([]byte{}, u...)
		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for x := range t {
				t[x] ^= u[x]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func cbcDecrypt(block cipher.Block, iv, data []byte) ([]byte, error) {
	bs := block.BlockSize()
	if len(iv) != bs || len(data) == 0 || len(data)%bs != 0 {
		return nil, errors.New("invalid encrypted content length")
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > bs || pad > len(out) {
		return nil, errKeystorePassword
	}
	for _, b := range out[len(out)-pad:] {
		if int(b) != pad {
			return nil, errKeystorePassword
		}
	}
	return out[:len(out)-pad], nil
}

func cbcEncrypt(block cipher.Block, iv, data []byte) []byte {
	bs := block.BlockSize()
	pad := bs - len(data)%bs
	padded := append(append([]byte{}, data...), make([]byte, pad)...)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(pad) //nolint:gosec // PKCS#7 padding length is at most the block size
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out
}

// decryptSafeContents decrypts one EncryptedData item.
func decryptSafeContents(alg pkixAlgorithm, encrypted []byte, password string) ([]byte, error) {
	switch {
	case alg.Algorithm.Equal(oidPBES2):
		var pbes2 struct {
			KDF    pkixAlgorithm
			Cipher pkixAlgorithm
		}
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &pbes2); err != nil {
			return nil, err
		}
		if !pbes2.KDF.Algorithm.Equal(oidPBKDF2) {
			return nil, fmt.Errorf("unsupported PKCS#12 key derivation %s", pbes2.KDF.Algorithm)
		}
		var kdf struct {
			Salt       []byte
			Iterations int
			KeyLength  int           `asn1:"optional"`
			PRF        pkixAlgorithm `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(pbes2.KDF.Parameters.FullBytes, &kdf); err != nil {
			return nil, err
		}
		newHash := func() hash.Hash { return sha1.New() } //nolint:gosec // PBKDF2 default PRF is HMAC-SHA-1
		if len(pbes2.KDF.Parameters.FullBytes) > 0 && kdf.PRF.Algorithm != nil {
			switch kdf.PRF.Algorithm.String() {
			case "1.2.840.113549.2.7":
			case "1.2.840.113549.2.9":
				newHash = sha256.New
			case "1.2.840.113549.2.10":
				newHash = sha512.New384
			case "1.2.840.113549.2.11":
				newHash = sha512.New
			default:
				return nil, fmt.Errorf("unsupported PBKDF2 PRF %s", kdf.PRF.Algorithm)
			}
		}
		if !pbes2.Cipher.Algorithm.Equal(oidAES256CBC) {
			return nil, fmt.Errorf("unsupported PKCS#12 cipher %s", pbes2.Cipher.Algorithm)
		}
		if kdf.Iterations <= 0 || kdf.Iterations > pkcs12MaxIterations {
			return nil, errors.New("invalid PBKDF2 iteration count")
		}
		// AES-256-CBC needs a 32-byte key. Reject any other declared length
		// before deriving, so a huge KeyLength cannot force a huge allocation.
		if kdf.KeyLength != 0 && kdf.KeyLength != 32 {
			return nil, fmt.Errorf("invalid PBKDF2 key length %d for AES-256-CBC", kdf.KeyLength)
		}
		key := pkcs12PBKDF2(newHash, []byte(password), kdf.Salt, kdf.Iterations, 32)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		var iv []byte
		if _, err := asn1.Unmarshal(pbes2.Cipher.Parameters.FullBytes, &iv); err != nil {
			return nil, err
		}
		return cbcDecrypt(block, iv, encrypted)
	case alg.Algorithm.Equal(oidPBES1SHA1DES3), alg.Algorithm.Equal(oidPBES1SHA1RC2):
		var pbe struct {
			Salt       []byte
			Iterations int
		}
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &pbe); err != nil {
			return nil, err
		}
		if pbe.Iterations <= 0 || pbe.Iterations > pkcs12MaxIterations {
			return nil, errors.New("invalid PBE iteration count")
		}
		pw := bmpPassword(password)
		newHash := sha1.New //nolint:gosec // legacy PKCS#12 PBE uses SHA-1
		if alg.Algorithm.Equal(oidPBES1SHA1DES3) {
			key := pkcs12KDF(newHash, pw, pbe.Salt, pbe.Iterations, 1, 24)
			iv := pkcs12KDF(newHash, pw, pbe.Salt, pbe.Iterations, 2, 8)
			block, err := newTripleDES(key)
			if err != nil {
				return nil, err
			}
			return cbcDecrypt(block, iv, encrypted)
		}
		key := pkcs12KDF(newHash, pw, pbe.Salt, pbe.Iterations, 1, 5)
		iv := pkcs12KDF(newHash, pw, pbe.Salt, pbe.Iterations, 2, 8)
		return cbcDecrypt(newRC2(key), iv, encrypted)
	}
	return nil, fmt.Errorf("unsupported PKCS#12 encryption algorithm %s", alg.Algorithm)
}

func newTripleDES(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key) //nolint:gosec // legacy PKCS#12 keystores encrypt with 3DES
}

// newRC2 returns a 40-bit RC2 cipher, the legacy PKCS#12 pbeWithSHAAnd40BitRC2.
func newRC2(key []byte) cipher.Block { return rc2.New(key, len(key)*8) }

func explicitContent(raw asn1.RawValue) (asn1.RawValue, error) {
	var inner asn1.RawValue
	if _, err := asn1.Unmarshal(raw.Bytes, &inner); err != nil {
		return inner, err
	}
	return inner, nil
}

func parsePKCS12(data []byte, password string) (*parsedKeystore, error) {
	var pfx p12PFX
	if _, err := asn1.Unmarshal(data, &pfx); err != nil {
		return nil, fmt.Errorf("%w: %w", errKeystoreFormat, err)
	}
	if pfx.Version != 3 || !pfx.AuthSafe.Type.Equal(oidData) {
		return nil, fmt.Errorf("%w: unsupported PKCS#12 version or content", errKeystoreFormat)
	}
	authSafe, err := explicitContent(pfx.AuthSafe.Content)
	if err != nil {
		return nil, err
	}
	if authSafe.Tag != asn1.TagOctetString {
		return nil, errors.New("invalid PKCS#12 authSafe")
	}
	layout := &pkcs12Layout{}
	pw := bmpPassword(password)
	if len(pfx.MacData.FullBytes) > 0 {
		var md p12MacData
		if _, err := asn1.Unmarshal(pfx.MacData.FullBytes, &md); err != nil {
			return nil, err
		}
		newHash, ok := hashForOID(md.Mac.Algorithm.Algorithm)
		if !ok {
			return nil, fmt.Errorf("unsupported PKCS#12 MAC algorithm %s", md.Mac.Algorithm.Algorithm)
		}
		if md.Iterations <= 0 || md.Iterations > pkcs12MaxIterations {
			return nil, errors.New("invalid PKCS#12 MAC iteration count")
		}
		want := pkcs12MAC(newHash, pw, md.MacSalt, authSafe.Bytes, md.Iterations)
		if !hmac.Equal(want, md.Mac.Digest) {
			// Some writers encode an empty password as empty bytes.
			if password != "" || !hmac.Equal(pkcs12MAC(newHash, nil, md.MacSalt, authSafe.Bytes, md.Iterations), md.Mac.Digest) {
				return nil, errKeystorePassword
			}
		}
		layout.macAlg = md.Mac.Algorithm.Algorithm
		layout.macSet = true
	}
	var items []p12ContentInfo
	if _, err := asn1.Unmarshal(authSafe.Bytes, &items); err != nil {
		return nil, err
	}
	k := &parsedKeystore{format: keystorePKCS12, p12: layout}
	for itemIdx, ci := range items {
		inner, err := explicitContent(ci.Content)
		if err != nil {
			return nil, err
		}
		var plain []byte
		switch {
		case ci.Type.Equal(oidData):
			if inner.Tag != asn1.TagOctetString {
				return nil, errors.New("invalid PKCS#12 data content")
			}
			plain = inner.Bytes
		case ci.Type.Equal(oidEncryptedData):
			var ed p12EncryptedData
			if _, err := asn1.Unmarshal(inner.FullBytes, &ed); err != nil {
				return nil, err
			}
			plain, err = decryptSafeContents(pkixAlgorithm(ed.EncryptedContentInfo.ContentEncryptionAlgorithm), ed.EncryptedContentInfo.EncryptedContent, password)
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported PKCS#12 content type %s", ci.Type)
		}
		layout.contents = append(layout.contents, ci)
		layout.plain = append(layout.plain, plain)
		var rawBags []asn1.RawValue
		if _, err := asn1.Unmarshal(plain, &rawBags); err != nil {
			return nil, fmt.Errorf("PKCS#12 safe contents: %w", err)
		}
		for _, rb := range rawBags {
			var bag p12SafeBag
			if _, err := asn1.Unmarshal(rb.FullBytes, &bag); err != nil {
				return nil, err
			}
			isCert := bag.ID.Equal(oidCertBag)
			layout.bags = append(layout.bags, p12RawBag{item: itemIdx, raw: rb, cert: isCert})
			if !isCert {
				continue
			}
			var cb struct {
				Type asn1.ObjectIdentifier
				Data asn1.RawValue `asn1:"tag:0,explicit"`
			}
			if _, err := asn1.Unmarshal(bag.Value.Bytes, &cb); err != nil {
				return nil, err
			}
			if !cb.Type.Equal(oidX509Cert) {
				continue
			}
			der, err := explicitContent(cb.Data)
			if err != nil {
				return nil, err
			}
			cert, err := certutil.ParseCertificate(der.Bytes)
			if err != nil {
				return nil, fmt.Errorf("PKCS#12 certificate bag: %w", err)
			}
			alias := ""
			aliasPresent := false
			trusted := false
			for _, a := range bag.Attributes {
				switch {
				case a.ID.Equal(oidFriendlyName):
					alias = decodePKCS12Name(a.Value.Bytes)
					aliasPresent = true
				case a.ID.Equal(oidTrustedUsage):
					trusted = true
				}
			}
			// Java treats a certificate bag without the trusted usage
			// attribute as part of a key entry's chain, not a trust entry.
			if !trusted {
				continue
			}
			k.entries = append(k.entries, keystoreEntry{alias: alias, cert: cert, raw: rb.FullBytes, aliasPresent: aliasPresent, origCert: cert})
			layout.bags[len(layout.bags)-1].modeled = true
		}
	}
	return k, nil
}

// ------------------------------------------------------- PKCS#12 writing

func derWrap(tag byte, content []byte) []byte {
	out := append([]byte{tag}, derLen(len(content))...)
	return append(out, content...)
}

func derSeq(parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return derWrap(0x30, c)
}

func derOID(oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic(err)
	}
	return b
}

func derInt(n int) []byte {
	b, err := asn1.Marshal(n)
	if err != nil {
		panic(err)
	}
	return b
}

func derOctet(b []byte) []byte { return derWrap(0x04, b) }

func derExplicit0(b []byte) []byte { return derWrap(0xa0, b) }

func derAlgNull(oid asn1.ObjectIdentifier) []byte {
	return derSeq(derOID(oid), []byte{0x05, 0x00})
}

func derBMPString(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(u))
	for _, c := range u {
		out = append(out, byte(c>>8), byte(c)) //nolint:gosec // UTF-16 code units split into bytes
	}
	return derWrap(0x1e, out)
}

func derSet(items [][]byte) []byte {
	sorted := append([][]byte{}, items...)
	sortByteSlices(sorted)
	var c []byte
	for _, it := range sorted {
		c = append(c, it...)
	}
	return derWrap(0x31, c)
}

func sortByteSlices(s [][]byte) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && bytesCompare(s[j], s[j-1]) < 0; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func bytesCompare(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// pkcs12CertBag encodes a trusted certificate bag the way keytool does.
func pkcs12CertBag(e keystoreEntry) []byte {
	if e.raw != nil {
		return e.raw
	}
	certBag := derSeq(derOID(oidX509Cert), derExplicit0(derOctet(e.cert.Raw)))
	attrs := derSet([][]byte{
		derSeq(derOID(oidFriendlyName), derWrap(0x31, derBMPString(e.alias))),
		derSeq(derOID(oidTrustedUsage), derWrap(0x31, derOID(oidAnyUsage))),
	})
	return derSeq(derOID(oidCertBag), derExplicit0(certBag), attrs)
}

// oidLocalKeyID is the PKCS #9 localKeyId bag attribute.
var oidLocalKeyID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}

// pkcs12BagHasLocalKeyID reports whether a bag has a localKeyId attribute.
func pkcs12BagHasLocalKeyID(bag *p12SafeBag) bool {
	for _, a := range bag.Attributes {
		if a.ID.Equal(oidLocalKeyID) {
			return true
		}
	}
	return false
}

// pkcs12BagAlias returns the friendlyName attribute of a bag, if it has one.
func pkcs12BagAlias(raw []byte) (string, bool) {
	var bag p12SafeBag
	if _, err := asn1.Unmarshal(raw, &bag); err != nil {
		return "", false
	}
	for _, a := range bag.Attributes {
		if a.ID.Equal(oidFriendlyName) {
			return decodePKCS12Name(a.Value.Bytes), true
		}
	}
	return "", false
}

// p12Slot describes one entry Java loads from a PKCS#12 file, in file order.
type p12Slot struct {
	bag     int    // index into layout.bags
	entry   int    // index into k.entries for modeled trusted entries, else -1
	alias   string // the alias Java assigns on load
	present bool   // the bag has a friendlyName attribute
	named   bool   // Java uses an explicit friendly name for this slot
}

// pkcs12Slots lists the entries Java loads, with the aliases it assigns.
// Bags Java admits without a friendlyName get numeric aliases "1", "2", ...
// in file order, in the same map as explicit names. A modeled entry whose
// alias the caller changed counts as explicitly named, and the rewrite
// writes that alias into the bag as its friendlyName.
//
// Only bags Java loads are listed. Java ignores plain keyBag bags, and it
// skips a shrouded private-key bag without a localKeyId unless it is the
// first shrouded private-key bag in the file.
func pkcs12Slots(k *parsedKeystore, layout *pkcs12Layout) ([]p12Slot, error) {
	entryOf := map[string][]int{}
	for i, e := range k.entries {
		if e.raw != nil {
			entryOf[string(e.raw)] = append(entryOf[string(e.raw)], i)
		}
	}
	var slots []p12Slot
	counter := 0
	// privateKeys counts the shrouded private-key bags seen so far, as Java
	// does while loading, so the first such bag is admitted even without a
	// localKeyId when later key bags follow it.
	privateKeys := 0
	for bi, b := range layout.bags {
		var bag p12SafeBag
		if _, err := asn1.Unmarshal(b.raw.FullBytes, &bag); err != nil {
			return nil, err
		}
		slot := p12Slot{bag: bi, entry: -1}
		switch {
		case b.modeled:
			ids := entryOf[string(b.raw.FullBytes)]
			if len(ids) == 0 {
				return nil, errors.New("PKCS#12 trusted certificate bag has no entry")
			}
			slot.entry = ids[0]
			entryOf[string(b.raw.FullBytes)] = ids[1:]
			e := k.entries[slot.entry]
			slot.alias, slot.present = e.alias, e.aliasPresent
			// The bag gets an explicit friendlyName when it had one, or when
			// the caller named an unnamed entry.
			slot.named = e.aliasPresent || e.alias != ""
		case bag.ID.Equal(oidShroudedKeyBag):
			privateKeys++
			if !pkcs12BagHasLocalKeyID(&bag) && privateKeys != 1 {
				// Java skips this key bag before assigning an alias.
				continue
			}
			slot.alias, slot.present = pkcs12BagAlias(b.raw.FullBytes)
			slot.named = slot.present
		case bag.ID.Equal(oidSecretBag):
			slot.alias, slot.present = pkcs12BagAlias(b.raw.FullBytes)
			slot.named = slot.present
		default:
			// Chain certificate bags and other bags are not separate entries.
			continue
		}
		if !slot.named {
			counter++
			slot.alias = strconv.Itoa(counter)
		}
		slots = append(slots, slot)
	}
	return slots, nil
}

// slotRetained reports whether the entry Java loads for slot is still kept.
// Modeled trusted certificate bags are bound to one parsed entry each, so
// clearing one of two identical bags removes that bag and not the other.
func slotRetained(k *parsedKeystore, slot p12Slot) bool {
	return slot.entry < 0 || (slot.entry < len(k.entries) && k.entries[slot.entry].cert != nil)
}

// checkPKCS12Aliases rejects a rewrite in which two entries Java loads would
// share an alias after Java's lower-casing, counting the numeric aliases Java
// gives bags without a friendlyName. Retained unnamed entries are written
// with that numeric alias as an explicit friendly name, so removing another
// unnamed entry does not renumber them.
func checkPKCS12Aliases(k *parsedKeystore, layout *pkcs12Layout) error {
	slots, err := pkcs12Slots(k, layout)
	if err != nil {
		return err
	}
	seen := map[string]string{}
	add := func(alias string) error {
		key := javaLowerCase(alias)
		if prev, ok := seen[key]; ok {
			return fmt.Errorf("PKCS#12 alias %q is already used by entry %q", alias, prev)
		}
		seen[key] = alias
		return nil
	}
	for _, slot := range slots {
		if !slotRetained(k, slot) {
			continue
		}
		if err := add(slot.alias); err != nil {
			return err
		}
	}
	for _, e := range k.entries {
		if e.raw == nil && e.cert != nil {
			// New bags always carry a friendlyName attribute.
			if err := add(e.alias); err != nil {
				return err
			}
		}
	}
	return nil
}

// derContent returns the content bytes of one DER element.
func derContent(elem []byte) ([]byte, error) {
	if len(elem) < 2 {
		return nil, errors.New("truncated DER element")
	}
	n := int(elem[1])
	off := 2
	if n&0x80 != 0 {
		l := n & 0x7f
		if l == 0 || l > 4 || len(elem) < 2+l {
			return nil, errors.New("invalid DER length")
		}
		n = 0
		for _, b := range elem[2 : 2+l] {
			n = n<<8 | int(b)
		}
		off = 2 + l
	}
	if len(elem)-off < n {
		return nil, errors.New("truncated DER element")
	}
	return elem[off : off+n], nil
}

// pkcs12BagWithFriendlyName returns the bag with a friendlyName attribute
// added, keeping its other attributes.
func pkcs12BagWithFriendlyName(raw []byte, alias string) ([]byte, error) {
	body, err := derContent(raw)
	if err != nil {
		return nil, err
	}
	attr := derSeq(derOID(oidFriendlyName), derWrap(0x31, derBMPString(alias)))
	var parts [][]byte
	rest := body
	for len(rest) > 0 {
		var v asn1.RawValue
		next, err := asn1.Unmarshal(rest, &v)
		if err != nil {
			return nil, err
		}
		parts = append(parts, v.FullBytes)
		rest = next
	}
	if len(parts) < 2 {
		return nil, errors.New("invalid PKCS#12 bag")
	}
	var attrs []byte
	if len(parts) > 2 {
		if parts[2][0] != 0x31 {
			return nil, errors.New("invalid PKCS#12 bag attributes")
		}
		inner, err := derContent(parts[2])
		if err != nil {
			return nil, err
		}
		attrs = inner
	}
	out := append(append([]byte{}, parts[0]...), parts[1]...)
	out = append(out, derWrap(0x31, append(append([]byte{}, attrs...), attr...))...)
	return derWrap(0x30, out), nil
}

// encodePKCS12 rewrites the keystore, keeping the original layout: bags of
// removed entries are dropped, new entries are appended to the item that
// held certificate bags (or the first item), and each item is re-encrypted
// with the algorithm it used.
func encodePKCS12(k *parsedKeystore, password string) ([]byte, error) {
	layout := k.p12
	if layout == nil || len(layout.contents) == 0 {
		layout = defaultPKCS12Layout()
	}
	if err := checkPKCS12Aliases(k, layout); err != nil {
		return nil, err
	}
	slots, err := pkcs12Slots(k, layout)
	if err != nil {
		return nil, err
	}
	slotOf := map[int]p12Slot{}
	for _, slot := range slots {
		slotOf[slot.bag] = slot
	}
	// Retained unnamed entries get the numeric alias Java assigned them on
	// load as an explicit friendly name, so removing another unnamed entry
	// cannot renumber them. An unnamed entry the caller renamed gets its new
	// alias as the friendly name instead.
	stamp := map[int]string{}
	rename := map[int]string{}
	for _, slot := range slots {
		if !slotRetained(k, slot) {
			continue
		}
		if slot.entry >= 0 && !k.entries[slot.entry].aliasPresent && k.entries[slot.entry].alias != "" {
			rename[slot.bag] = k.entries[slot.entry].alias
			continue
		}
		if slot.named {
			continue
		}
		if slot.entry >= 0 && k.entries[slot.entry].aliasPresent {
			// The caller gave the retained entry an explicit empty name.
			continue
		}
		stamp[slot.bag] = slot.alias
	}
	items := make([][]byte, len(layout.contents))
	certItem := 0
	foundCertItem := false
	for bi, b := range layout.bags {
		if b.cert && !foundCertItem {
			certItem = b.item
			foundCertItem = true
		}
		raw := b.raw.FullBytes
		if b.cert && raw != nil {
			// Only trusted certificate entries the parser modeled can be
			// removed. Other certificate bags (key chain bags and non-X.509
			// bags) are kept unchanged.
			if b.modeled {
				slot, ok := slotOf[bi]
				if !ok || !slotRetained(k, slot) {
					continue
				}
			}
		}
		if alias, ok := rename[bi]; ok {
			named, err := pkcs12BagWithFriendlyName(raw, alias)
			if err != nil {
				return nil, err
			}
			raw = named
		}
		if alias, ok := stamp[bi]; ok {
			named, err := pkcs12BagWithFriendlyName(raw, alias)
			if err != nil {
				return nil, err
			}
			raw = named
		}
		items[b.item] = append(items[b.item], raw...)
	}
	for _, e := range k.entries {
		if e.raw == nil && e.cert != nil {
			items[certItem] = append(items[certItem], pkcs12CertBag(e)...)
		}
	}
	var authSafe []byte
	for i, ci := range layout.contents {
		plain := derWrap(0x30, items[i])
		switch {
		case ci.Type.Equal(oidData):
			authSafe = append(authSafe, derSeq(derOID(oidData), derExplicit0(derOctet(plain)))...)
		case ci.Type.Equal(oidEncryptedData):
			inner, err := explicitContent(ci.Content)
			if err != nil {
				return nil, err
			}
			var ed p12EncryptedData
			if _, err := asn1.Unmarshal(inner.FullBytes, &ed); err != nil {
				return nil, err
			}
			algDER, enc, err := encryptSafeContents(pkixAlgorithm(ed.EncryptedContentInfo.ContentEncryptionAlgorithm), plain, password)
			if err != nil {
				return nil, err
			}
			eci := derSeq(derOID(oidData), algDER, derWrap(0x80, enc))
			authSafe = append(authSafe, derSeq(derOID(oidEncryptedData), derExplicit0(derSeq(derInt(0), eci)))...)
		default:
			return nil, fmt.Errorf("unsupported PKCS#12 content type %s", ci.Type)
		}
	}
	authSafeDER := derWrap(0x30, authSafe)
	pfxBody := append(derInt(3), derSeq(derOID(oidData), derExplicit0(derOctet(authSafeDER)))...)
	if layout.macSet {
		newHash, ok := hashForOID(layout.macAlg)
		if !ok {
			return nil, fmt.Errorf("unsupported PKCS#12 MAC algorithm %s", layout.macAlg)
		}
		salt := make([]byte, 20)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		const iterations = 10000
		mac := pkcs12MAC(newHash, bmpPassword(password), salt, authSafeDER, iterations)
		alg := derAlgNull(layout.macAlg)
		if layout.macAlg.Equal(oidSHA256) || layout.macAlg.Equal(oidSHA384) || layout.macAlg.Equal(oidSHA512) {
			alg = derSeq(derOID(layout.macAlg))
		}
		pfxBody = append(pfxBody, derSeq(derSeq(alg, derOctet(mac)), derOctet(salt), derInt(iterations))...)
	}
	return derSeq(pfxBody), nil
}

// decodePKCS12Name decodes a BMPString or UTF8String attribute value.
func decodePKCS12Name(b []byte) string {
	var v asn1.RawValue
	if _, err := asn1.Unmarshal(b, &v); err != nil {
		return ""
	}
	if v.Tag == asn1.TagBMPString {
		u := make([]uint16, 0, len(v.Bytes)/2)
		for i := 0; i+1 < len(v.Bytes); i += 2 {
			u = append(u, binary.BigEndian.Uint16(v.Bytes[i:]))
		}
		return string(utf16.Decode(u))
	}
	return string(v.Bytes)
}

func defaultPKCS12Layout() *pkcs12Layout {
	return &pkcs12Layout{
		contents: []p12ContentInfo{{Type: oidData}},
		plain:    [][]byte{nil},
		macAlg:   oidSHA256,
		macSet:   true,
	}
}

// AlgorithmRaw re-encodes the algorithm identifier.
func (a pkixAlgorithm) AlgorithmRaw() []byte {
	b, err := asn1.Marshal(struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}{a.Algorithm, a.Parameters})
	if err != nil {
		panic(err)
	}
	return b
}

// encryptSafeContents encrypts with the algorithm of the original, using a
// fresh salt and IV, and returns the new algorithm identifier and ciphertext.
func encryptSafeContents(alg pkixAlgorithm, plain []byte, password string) ([]byte, []byte, error) {
	switch {
	case alg.Algorithm.Equal(oidPBES2):
		var pbes2 struct {
			KDF    pkixAlgorithm
			Cipher pkixAlgorithm
		}
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &pbes2); err != nil {
			return nil, nil, err
		}
		var kdf struct {
			Salt       []byte
			Iterations int
			KeyLength  int           `asn1:"optional"`
			PRF        pkixAlgorithm `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(pbes2.KDF.Parameters.FullBytes, &kdf); err != nil {
			return nil, nil, err
		}
		newHash := func() hash.Hash { return sha1.New() } //nolint:gosec // PBKDF2 default PRF is HMAC-SHA-1
		switch kdf.PRF.Algorithm.String() {
		case "1.2.840.113549.2.9":
			newHash = sha256.New
		case "1.2.840.113549.2.10":
			newHash = sha512.New384
		case "1.2.840.113549.2.11":
			newHash = sha512.New
		}
		if kdf.KeyLength != 0 && kdf.KeyLength != 32 {
			return nil, nil, fmt.Errorf("invalid PBKDF2 key length %d for AES-256-CBC", kdf.KeyLength)
		}
		salt := make([]byte, 20)
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		if _, err := rand.Read(iv); err != nil {
			return nil, nil, err
		}
		key := pkcs12PBKDF2(newHash, []byte(password), salt, kdf.Iterations, 32)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, err
		}
		// Rebuild parameters with the new salt and IV.
		kdfDER := append(derOctet(salt), derInt(kdf.Iterations)...)
		if kdf.KeyLength > 0 {
			kdfDER = append(kdfDER, derInt(kdf.KeyLength)...)
		}
		if kdf.PRF.Algorithm != nil {
			kdfDER = append(kdfDER, kdf.PRF.AlgorithmRaw()...)
		}
		params := derSeq(derSeq(derOID(oidPBKDF2), derSeq(kdfDER)), derSeq(derOID(oidAES256CBC), derOctet(iv)))
		return derSeq(derOID(oidPBES2), params), cbcEncrypt(block, iv, plain), nil
	case alg.Algorithm.Equal(oidPBES1SHA1DES3), alg.Algorithm.Equal(oidPBES1SHA1RC2):
		var pbe struct {
			Salt       []byte
			Iterations int
		}
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &pbe); err != nil {
			return nil, nil, err
		}
		salt := make([]byte, 8)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		params := derSeq(derOctet(salt), derInt(pbe.Iterations))
		pw := bmpPassword(password)
		newHash := sha1.New //nolint:gosec // legacy PKCS#12 PBE uses SHA-1
		if alg.Algorithm.Equal(oidPBES1SHA1DES3) {
			key := pkcs12KDF(newHash, pw, salt, pbe.Iterations, 1, 24)
			iv := pkcs12KDF(newHash, pw, salt, pbe.Iterations, 2, 8)
			block, err := newTripleDES(key)
			if err != nil {
				return nil, nil, err
			}
			return derSeq(derOID(oidPBES1SHA1DES3), params), cbcEncrypt(block, iv, plain), nil
		}
		key := pkcs12KDF(newHash, pw, salt, pbe.Iterations, 1, 5)
		iv := pkcs12KDF(newHash, pw, salt, pbe.Iterations, 2, 8)
		return derSeq(derOID(oidPBES1SHA1RC2), params), cbcEncrypt(newRC2(key), iv, plain), nil
	}
	return nil, nil, fmt.Errorf("unsupported PKCS#12 encryption algorithm %s", alg.Algorithm)
}
