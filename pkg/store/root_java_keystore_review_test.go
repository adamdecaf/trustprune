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
	"crypto/sha1" //nolint:gosec // JKS integrity uses SHA-1 by definition
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func codecNegativeSerialCert(t *testing.T) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "negative-serial.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("negative-serial.pem: no PEM block")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err == nil {
		t.Skip("crypto/x509 accepts negative serial numbers here")
	}
	return &x509.Certificate{Raw: block.Bytes}
}

// jksWithDigest appends the JKS integrity digest for password to body.
func jksWithDigest(body []byte, password string) []byte {
	h := sha1.New() //nolint:gosec // JKS integrity uses SHA-1 by definition
	h.Write(jksPasswordBytes(password))
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(body)
	return h.Sum(body)
}

func TestKeystoreCodec_JKSModifiedUTF8(t *testing.T) {
	aliases := []string{"root😀", "nul\x00alias", "café", "ascii-only"}
	for _, alias := range aliases {
		enc, err := jksUTF(alias)
		if err != nil {
			t.Fatalf("%q: %v", alias, err)
		}
		got, err := decodeJKSModifiedUTF8(enc[2:])
		if err != nil || got != alias {
			t.Errorf("%q: decoded %q, err %v", alias, got, err)
		}
		if int(binary.BigEndian.Uint16(enc)) != len(enc)-2 {
			t.Errorf("%q: length prefix %d, bytes %d", alias, binary.BigEndian.Uint16(enc), len(enc)-2)
		}
	}
	// Supplementary characters use surrogate pairs, three bytes each, and
	// U+0000 is C0 80, as Java writes them.
	enc, _ := jksUTF("root😀")
	if want := []byte("root\xed\xa0\xbd\xed\xb8\x80"); !bytes.Equal(enc[2:], want) {
		t.Errorf("root😀 encoded as % x, want % x", enc[2:], want)
	}
	enc, _ = jksUTF("a\x00b")
	if want := []byte{'a', 0xc0, 0x80, 'b'}; !bytes.Equal(enc[2:], want) {
		t.Errorf("NUL encoded as % x, want % x", enc[2:], want)
	}
	enc, _ = jksUTF("ascii-only")
	if !bytes.Equal(enc[2:], []byte("ascii-only")) {
		t.Errorf("ASCII alias changed: % x", enc[2:])
	}
	for _, bad := range [][]byte{{0x00}, {0xf0, 0x9f, 0x98, 0x80}, {0xc0}, {0xc1, 0x81}, {0xe0, 0x80, 0x80}, {0x80}} {
		if _, err := decodeJKSModifiedUTF8(bad); err == nil {
			t.Errorf("invalid modified UTF-8 % x accepted", bad)
		}
	}
	if _, err := jksUTF("bad\xffutf8"); err == nil {
		t.Error("invalid UTF-8 alias accepted")
	}
}

func TestKeystoreCodec_JKSModifiedUTF8RoundTrip(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	alias := "root😀"
	// Written by the encoder, read back by the codec.
	data := encoderKeystore(t, keystoreJKS, "changeit", []string{alias}, []*x509.Certificate{local})
	if !bytes.Contains(data, []byte("root\xed\xa0\xbd\xed\xb8\x80")) {
		t.Error("encoder did not write the alias in modified UTF-8")
	}
	k, err := parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 1 || k.entries[0].alias != alias {
		t.Fatalf("encoder alias read back as %v", codecAliases(k))
	}

	if _, err := exec.LookPath("keytool"); err != nil {
		return
	}
	if runtime.GOOS == "windows" {
		// Windows passes command-line arguments to keytool through the
		// active code page, which cannot carry an emoji alias. Check with
		// keytool that it reads the encoder's emoji alias from the file,
		// without putting the alias on the command line.
		out, err := runKeytool(t, "-list", "-keystore", codecWrite(t, "emoji.jks", data), "-storepass", "changeit")
		if err != nil {
			t.Fatalf("keytool -list: %v: %s", err, out)
		}
		return
	}
	// Written by keytool, read by the codec, rewritten, and read by keytool.
	p := filepath.Join(t.TempDir(), "emoji.jks")
	keytoolImport(t, p, "JKS", "changeit", alias, local)
	data, err = os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	k, err = parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 1 || k.entries[0].alias != alias {
		t.Fatalf("keytool alias read back as %v", codecAliases(k))
	}
	k.entries = append(k.entries, keystoreEntry{alias: "new😀", cert: codecCert(t, "example.crt"), when: time.Now()})
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	keytoolCheck(t, codecWrite(t, "emoji.jks", out), "changeit", alias, "new😀")
}

func TestKeystoreCodec_JKSAliasTooLong(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	for _, alias := range []string{strings.Repeat("a", math.MaxUint16+1), strings.Repeat("😀", math.MaxUint16/6+1)} {
		k := &parsedKeystore{format: keystoreJKS, version: 2}
		k.entries = append(k.entries, keystoreEntry{alias: alias, cert: local, when: time.Now()})
		if out, err := k.encode("changeit"); err == nil {
			t.Errorf("alias of %d characters encoded into %d bytes without error", len(alias), len(out))
		}
	}
	// The longest alias that fits is still written.
	k := &parsedKeystore{format: keystoreJKS, version: 2}
	k.entries = append(k.entries, keystoreEntry{alias: strings.Repeat("a", math.MaxUint16), cert: local, when: time.Now()})
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseKeystore(out, "changeit")
	if err != nil || len(parsed.entries) != 1 || len(parsed.entries[0].alias) != math.MaxUint16 {
		t.Fatalf("longest alias: entries %d err %v", len(parsed.entries), err)
	}
}

func TestKeystoreCodec_JKSDeclaredLengthOverflow(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	jks := encoderKeystore(t, keystoreJKS, "changeit", []string{"local"}, []*x509.Certificate{local})
	// Certificate length field of the single trusted entry: after the
	// 12-byte header, tag, alias, timestamp, and certificate type.
	off := 12 + 4 + 2 + len("local") + 8 + 2 + len("X.509")
	if got := binary.BigEndian.Uint32(jks[off:]); int(got) != len(local.Raw) {
		t.Fatalf("certificate length at %d is %d, want %d", off, got, len(local.Raw))
	}
	for _, n := range []uint32{0x7fffffff, 0x7ffffffe, 0x80000000, 0xffffffff} {
		bad := append([]byte{}, jks...)
		binary.BigEndian.PutUint32(bad[off:], n)
		bad = jksWithDigest(bad[:len(bad)-sha1.Size], "changeit")
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("declared length %#x: panic %v", n, r)
				}
			}()
			if _, err := parseKeystore(bad, "changeit"); err == nil {
				t.Errorf("declared length %#x accepted", n)
			}
		}()
	}
}

func TestKeystoreCodec_NegativeSerial(t *testing.T) {
	neg := codecNegativeSerialCert(t)
	for _, f := range []keystoreFormat{keystoreJKS, keystorePKCS12} {
		data := encoderKeystore(t, f, "changeit", []string{"neg"}, []*x509.Certificate{neg})
		k, err := parseKeystore(data, "changeit")
		if err != nil {
			t.Errorf("format %d: negative serial certificate: %v", f, err)
			continue
		}
		if len(k.entries) != 1 || !bytes.Equal(k.entries[0].cert.Raw, neg.Raw) {
			t.Errorf("format %d: negative serial certificate not kept verbatim", f)
			continue
		}
		out, err := k.encode("changeit")
		if err != nil {
			t.Errorf("format %d: encode: %v", f, err)
			continue
		}
		if _, err := parseKeystore(out, "changeit"); err != nil {
			t.Errorf("format %d: reparse: %v", f, err)
		}
	}
}

// pbes2Params builds PBES2 parameters for PBKDF2 with HMAC-SHA-256 and
// AES-256-CBC. keyLenDER, when non-nil, is the encoded KeyLength INTEGER.
func pbes2Params(salt, iv, keyLenDER []byte, iterations int) []byte {
	kdf := append(derOctet(salt), derInt(iterations)...)
	kdf = append(kdf, keyLenDER...)
	kdf = append(kdf, derSeq(derOID(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}))...)
	return derSeq(derSeq(derOID(oidPBKDF2), derSeq(kdf)), derSeq(derOID(oidAES256CBC), derOctet(iv)))
}

func TestKeystoreCodec_PBKDF2KeyLength(t *testing.T) {
	salt := []byte("saltsalt")
	iv := make([]byte, 16)
	plain := derWrap(0x30, nil)
	key := pkcs12PBKDF2(sha256.New, []byte("changeit"), salt, 10, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc := cbcEncrypt(block, iv, plain) //nolint:gosec // fixed IV for a decryption test
	parse := func(keyLenDER []byte) error {
		params := pbes2Params(salt, iv, keyLenDER, 10)
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(params, &raw); err != nil {
			t.Fatal(err)
		}
		alg := pkixAlgorithm{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params, Bytes: raw.Bytes}}
		_, err := decryptSafeContents(alg, enc, "changeit")
		return err
	}
	if err := parse(nil); err != nil {
		t.Errorf("omitted key length: %v", err)
	}
	if err := parse(derInt(32)); err != nil {
		t.Errorf("key length 32: %v", err)
	}
	for _, n := range []int{16, 31, 33, 64, 1073741824} {
		if err := parse(derInt(n)); err == nil || !strings.Contains(err.Error(), "key length") {
			t.Errorf("key length %d: err %v", n, err)
		}
	}
}

func TestKeystoreCodec_PKCS12SkipsRemovedNewEntry(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	data := encoderKeystore(t, keystorePKCS12, "changeit", []string{"local"}, []*x509.Certificate{local})
	k, err := parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	k.entries = append(k.entries,
		keystoreEntry{alias: "gone", cert: nil, when: time.Now()},
		keystoreEntry{alias: "example", cert: example, when: time.Now()})
	out, err := k.encode("changeit")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := parseKeystore(out, "changeit")
	if err != nil || strings.Join(codecAliases(k2), ",") != "example,local" {
		t.Fatalf("aliases %v err %v", codecAliases(k2), err)
	}
}

func TestKeystoreCodec_PKCS12KeepsUnmodeledCertBags(t *testing.T) {
	local := codecCert(t, "localcert.pem")
	example := codecCert(t, "example.crt")
	data := encoderKeystore(t, keystorePKCS12, "changeit", []string{"local", "example"}, []*x509.Certificate{local, example})
	k, err := parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	// A certificate bag of a type other than X.509 that carries the trusted
	// usage attribute. The parser does not model it as a trust entry.
	marker := []byte("unmodeled-sdsi-certificate")
	sdsi := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 2}
	certBag := derSeq(derOID(sdsi), derExplicit0(derOctet(marker)))
	attrs := derSet([][]byte{derSeq(derOID(oidTrustedUsage), derWrap(0x31, derOID(oidAnyUsage)))})
	raw := derSeq(derOID(oidCertBag), derExplicit0(certBag), attrs)
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &rv); err != nil {
		t.Fatal(err)
	}
	item := k.p12.bags[0].item
	k.p12.bags = append(k.p12.bags, p12RawBag{item: item, raw: rv, cert: true})

	rewrite := func(k *parsedKeystore) []byte {
		out, err := k.encode("changeit")
		if err != nil {
			t.Fatal(err)
		}
		again, err := parseKeystore(out, "changeit")
		if err != nil {
			t.Fatal(err)
		}
		var plain []byte
		for _, p := range again.p12.plain {
			plain = append(plain, p...)
		}
		if !bytes.Contains(plain, marker) {
			t.Error("unmodeled certificate bag was dropped on rewrite")
		}
		return out
	}
	rewrite(k)

	// Removing a modeled entry still drops that entry and keeps the bag.
	k, err = parseKeystore(data, "changeit")
	if err != nil {
		t.Fatal(err)
	}
	k.p12.bags = append(k.p12.bags, p12RawBag{item: item, raw: rv, cert: true})
	for i := range k.entries {
		if k.entries[i].alias == "example" {
			k.entries[i].cert = nil
		}
	}
	out := rewrite(k)
	k2, err := parseKeystore(out, "changeit")
	if err != nil || strings.Join(codecAliases(k2), ",") != "local" {
		t.Fatalf("after removal: aliases %v err %v", codecAliases(k2), err)
	}
}
