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
	// The word boundaries are computed once, when the first capital sigma is
	// seen, and reused for every sigma in the alias.
	var boundaries map[int]bool
	for i, r := range runes {
		switch r {
		case 0x0130:
			b.WriteString("i\u0307")
		case 0x03A3:
			if boundaries == nil {
				boundaries = javaWordBoundaries(runes)
			}
			if finalSigma(runes, i, boundaries) {
				b.WriteRune(0x03C2)
			} else {
				b.WriteRune(0x03C3)
			}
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
func finalSigma(runes []rune, i int, br map[int]bool) bool {
	before := false
	for j := i; j > 0 && !br[j]; j-- {
		if casedRune(runes[j-1]) {
			before = true
			break
		}
	}
	if !before {
		return false
	}
	for j := i + 1; j < len(runes) && !br[j]; j++ {
		if casedRune(runes[j]) {
			return false
		}
	}
	return true
}

// javaWordBoundaries returns the set of word boundary positions, as rune
// indexes, that Java's BreakIterator.getWordInstance(Locale.ENGLISH) finds in
// runes. It follows the word break rules of JDK 21
// (sun/text/resources/BreakIteratorRules). Format characters other than
// U+00AD are ignored, as the rules' <ignore> set specifies.
func javaWordBoundaries(runes []rune) map[int]bool {
	type kept struct {
		r   rune
		idx int
	}
	var ks []kept
	for i, r := range runes {
		if unicode.Is(unicode.Cf, r) && r != 0x00AD {
			continue
		}
		ks = append(ks, kept{r, i})
	}
	n := len(ks)
	at := func(i int) rune { return ks[i].r }
	enclosing := func(r rune) bool { return unicode.In(r, unicode.Mn, unicode.Me) }
	kanji := func(r rune) bool {
		return r == 0x3005 || (r >= 0x4E00 && r <= 0x9FA5) || (r >= 0xF900 && r <= 0xFA2D)
	}
	kata := func(r rune) bool { return (r >= 0x30A1 && r <= 0x30FA) || r == 0x30FD || r == 0x30FE }
	hira := func(r rune) bool { return (r >= 0x3041 && r <= 0x3094) || r == 0x309D || r == 0x309E }
	cjkDiacrit := func(r rune) bool { return (r >= 0x3099 && r <= 0x309C) || r == 0x30FB || r == 0x30FC }
	letterBase := func(r rune) bool {
		return (unicode.IsLetter(r) || unicode.Is(unicode.Mc, r)) &&
			!kanji(r) && !kata(r) && !hira(r) && !cjkDiacrit(r)
	}
	digitBase := func(r rune) bool { return unicode.IsNumber(r) }
	midWord := func(r rune) bool {
		return unicode.In(r, unicode.Pd, unicode.Pc) || r == 0x00AD || r == 0x2027 || r == '"' || r == '\'' || r == '.'
	}
	midNum := func(r rune) bool { return r == '"' || r == '\'' || r == ',' || r == 0x066B || r == '.' }
	preNum := func(r rune) bool { return (unicode.Is(unicode.Sc, r) && r != 0x00A2) || r == '#' || r == '.' }
	postNum := func(r rune) bool {
		return r == '%' || r == '&' || r == 0x00A2 || r == 0x066A || r == 0x2030 || r == 0x2031
	}
	// let returns the end of a letter followed by enclosing marks, or -1.
	let := func(i int) int {
		if i >= n || !letterBase(at(i)) {
			return -1
		}
		i++
		for i < n && enclosing(at(i)) {
			i++
		}
		return i
	}
	dgt := func(i int) int {
		if i >= n || !digitBase(at(i)) {
			return -1
		}
		i++
		for i < n && enclosing(at(i)) {
			i++
		}
		return i
	}
	letters := func(j int) int {
		for {
			k := let(j)
			if k < 0 {
				return j
			}
			j = k
		}
	}
	digits := func(j int) int {
		for {
			k := dgt(j)
			if k < 0 {
				return j
			}
			j = k
		}
	}
	// word matches (<let><let>*(<mid-word><let><let>*)*){<danda>}, or -1.
	word := func(i int) int {
		j := let(i)
		if j < 0 {
			return -1
		}
		j = letters(j)
		for j < n && midWord(at(j)) {
			k := let(j + 1)
			if k < 0 {
				break
			}
			j = letters(k)
		}
		if j < n && (at(j) == 0x0964 || at(j) == 0x0965) {
			j++
		}
		return j
	}
	// number matches <dgt><dgt>*(<mid-num><dgt><dgt>*)*, or -1.
	number := func(i int) int {
		j := dgt(i)
		if j < 0 {
			return -1
		}
		j = digits(j)
		for j < n && midNum(at(j)) {
			k := dgt(j + 1)
			if k < 0 {
				break
			}
			j = digits(k)
		}
		return j
	}

	br := map[int]bool{0: true, len(runes): true}
	i := 0
	for i < n {
		best := i + 1 // break after every character by default
		// {<word>}(<number><word>)*{<number>{<post-num>}}
		j, count, lastNumber := i, 0, false
		for {
			if k := word(j); k >= 0 {
				j, count, lastNumber = k, count+1, false
				if k2 := number(j); k2 >= 0 {
					j, lastNumber = k2, true
					continue
				}
				break
			}
			if k := number(j); k >= 0 && count == 0 {
				j, count, lastNumber = k, count+1, true
				continue
			}
			break
		}
		if count > 0 {
			if lastNumber && j < n && postNum(at(j)) {
				j++
			}
			best = max(best, j)
		}
		// <pre-num>(<number><word>)*{<number>{<post-num>}}
		if preNum(at(i)) {
			if k := number(i + 1); k >= 0 {
				j = k
				for {
					kw := word(j)
					if kw < 0 {
						break
					}
					j = kw
					kn := number(j)
					if kn < 0 {
						break
					}
					j = kn
				}
				if j < n && postNum(at(j)) {
					j++
				}
				best = max(best, j)
			}
		}
		// whitespace runs, optionally with a trailing line separator
		r := at(i)
		if unicode.Is(unicode.Zs, r) || r == '\t' || r == '\r' {
			j = i
			for j < n && (unicode.Is(unicode.Zs, at(j)) || at(j) == '\t') {
				j++
			}
			lineSep := func(x rune) bool { return x == '\n' || x == '\f' || x == '\u2028' || x == '\u2029' }
			if j < n && at(j) == '\r' {
				j++
				if j < n && lineSep(at(j)) {
					j++
				}
			} else if j < n && lineSep(at(j)) {
				j++
			}
			best = max(best, j)
		}
		if kata(r) || cjkDiacrit(r) {
			j = i
			for j < n && (kata(at(j)) || cjkDiacrit(at(j))) {
				j++
			}
			best = max(best, j)
		}
		if hira(r) || cjkDiacrit(r) {
			j = i
			for j < n && (hira(at(j)) || cjkDiacrit(at(j))) {
				j++
			}
			best = max(best, j)
		}
		if kanji(r) {
			j = i
			for j < n && kanji(at(j)) {
				j++
			}
			best = max(best, j)
		}
		// <base><enclosing><enclosing>*
		if !enclosing(r) && !unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) && i+1 < n && enclosing(at(i+1)) {
			j = i + 1
			for j < n && enclosing(at(j)) {
				j++
			}
			best = max(best, j)
		}
		if best >= n {
			br[len(runes)] = true
		} else {
			br[ks[best].idx] = true
		}
		i = best
	}
	return br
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
