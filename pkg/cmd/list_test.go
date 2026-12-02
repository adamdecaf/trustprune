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

package cmd

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/adamdecaf/trustprune/pkg/mobileconfig"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/ui"
)

func TestCmdList__file(t *testing.T) {
	t.Parallel()

	cfg := ui.Config{
		Count: true,
	}
	err := ListCertsFromFile("../../testdata/example.crt", &cfg)
	if err != nil {
		t.Fatal(err)
	}
}

func TestListCertsFromFileMobileconfig(t *testing.T) {
	t.Parallel()

	cert := mustCreateCert(t, "Profile Root", "US", 21)
	body, err := mobileconfig.Encode([]*x509.Certificate{cert}, mobileconfig.EncodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "roots.mobileconfig")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out.txt")
	if err := ListCertsFromFile(path, &ui.Config{Count: true, Outfile: out}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "1\n" {
		t.Fatalf("count = %q", got)
	}

	bplist := filepath.Join(t.TempDir(), "roots.mobileconfig")
	if err := os.WriteFile(bplist, []byte("bplist00not-xml"), 0o644); err != nil {
		t.Fatal(err)
	}
	out2 := filepath.Join(t.TempDir(), "out.txt")
	err = ListCertsFromFile(bplist, &ui.Config{Count: true, Outfile: out2})
	if err == nil {
		t.Fatal("expected binary plist error")
	}
	msg := err.Error()
	if !strings.Contains(msg, bplist) || !strings.Contains(msg, "plutil") {
		t.Fatalf("error = %q", msg)
	}
	if _, statErr := os.Stat(out2); !os.IsNotExist(statErr) {
		t.Fatalf("list wrote output for a binary plist: %v", statErr)
	}
}

func TestListCertsFromFileSignedMobileconfigUnwrapError(t *testing.T) {
	t.Parallel()

	// DER SEQUENCE that embeds a plist marker but is not parseable
	// SignedData. The CLI error must include the openssl hint and
	// must not append an encoding/asn1 structure dump.
	junk := []byte{0x30, 0x0c, 0xff, 0xfe}
	junk = append(junk, []byte("<plist version=\"1.0\">")...)
	path := filepath.Join(t.TempDir(), "signed.mobileconfig")
	if err := os.WriteFile(path, junk, 0o644); err != nil {
		t.Fatal(err)
	}
	err := ListCertsFromFile(path, &ui.Config{})
	if err == nil {
		t.Fatal("expected unwrap error")
	}
	msg := err.Error()
	if !strings.Contains(msg, path) {
		t.Fatalf("error should name the file: %q", msg)
	}
	if !strings.Contains(msg, "openssl smime -verify -noverify -inform DER") {
		t.Fatalf("missing openssl hint: %q", msg)
	}
	if strings.Contains(msg, "defaultValue") || strings.Contains(msg, "RawContent") || strings.Contains(msg, "asn1:") {
		t.Fatalf("error leaked parser internals: %q", msg)
	}
}

func TestListCertsFromFileParseErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.txt")
	if err := os.WriteFile(garbage, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{garbage, empty} {
		for _, count := range []bool{false, true} {
			out := filepath.Join(t.TempDir(), "out.txt")
			err := ListCertsFromFile(path, &ui.Config{Count: count, Outfile: out})
			if err == nil {
				t.Fatal("expected error")
			}
			msg := err.Error()
			want := "no certificates in " + path
			if !strings.Contains(msg, want) {
				t.Fatalf("error = %q, want %q", msg, want)
			}
			if strings.Contains(msg, "no certificates to display") {
				t.Fatalf("fell through to empty list: %q", msg)
			}
			if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
				t.Fatalf("list wrote output for a parse failure (count=%v): %v", count, statErr)
			}
		}
	}
}

func TestListCertsFromFileGzip(t *testing.T) {
	t.Parallel()

	pem, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gzPath := filepath.Join(dir, "example.crt.gz")
	writeGzipFile(t, gzPath, pem)

	out := filepath.Join(t.TempDir(), "out.txt")
	if err := ListCertsFromFile(gzPath, &ui.Config{Count: true, Outfile: out}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "1\n" {
		t.Fatalf("count = %q", got)
	}

	// gzip magic without a .gz suffix
	magicPath := filepath.Join(dir, "example.crt.gzipped")
	writeGzipFile(t, magicPath, pem)
	out2 := filepath.Join(t.TempDir(), "out.txt")
	if err := ListCertsFromFile(magicPath, &ui.Config{Count: true, Outfile: out2}); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(out2)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "1\n" {
		t.Fatalf("count = %q", got)
	}

	// pinned Mozilla certdata.txt.gz
	out3 := filepath.Join(t.TempDir(), "out.txt")
	if err := ListCertsFromFile("../../testdata/certdata.txt.gz", &ui.Config{Count: true, Outfile: out3}); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(out3)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(got)))
	if err != nil {
		t.Fatal(err)
	}
	if n <= 0 {
		t.Fatalf("certdata.txt.gz count = %d", n)
	}

	bad := filepath.Join(dir, "bad.gz")
	if err := os.WriteFile(bad, []byte("not gzip"), 0o644); err != nil {
		t.Fatal(err)
	}
	out4 := filepath.Join(t.TempDir(), "out.txt")
	err = ListCertsFromFile(bad, &ui.Config{Count: true, Outfile: out4})
	if err == nil {
		t.Fatal("expected gzip error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "gzip") || !strings.Contains(msg, bad) {
		t.Fatalf("error = %q", msg)
	}
	if _, statErr := os.Stat(out4); !os.IsNotExist(statErr) {
		t.Fatalf("list wrote output for a gzip failure: %v", statErr)
	}
}

func writeGzipFile(t *testing.T, path string, body []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGunzipWithLimitSizeCap(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(bytes.Repeat([]byte("A"), 200)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bomb.gz")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := gunzipWithLimit(path, buf.Bytes(), 64)
	if err == nil {
		t.Fatal("expected decompressed size cap error")
	}
	msg := err.Error()
	if !strings.Contains(msg, path) || !strings.Contains(msg, "decompressed size exceeds") || !strings.Contains(msg, "64") {
		t.Fatalf("error = %q", msg)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "certdata.txt.gz"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := gunzipIfNeeded(filepath.Join("..", "..", "testdata", "certdata.txt.gz"), raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("certdata.txt.gz decompressed to empty")
	}
	if int64(len(out)) > maxGunzipSize {
		t.Fatalf("certdata uncompressed %d exceeds cap %d", len(out), maxGunzipSize)
	}
}

func TestCmdList__url(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f, err := os.Open("../../testdata/certdata.txt.gz")
		if err != nil {
			t.Fatal(err)
		}
		r, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(w, r)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatal("no bytes written")
		}
	}))
	defer ts.Close()

	// Read certs from url
	out := filepath.Join(t.TempDir(), "count.txt")
	cfg := ui.Config{
		Count:   true,
		Outfile: out,
	}
	err := ListCertsFromURL(fmt.Sprintf("http://%s", ts.Listener.Addr().String()), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(got)))
	if err != nil || n < 1 {
		t.Fatalf("count = %q", got)
	}
}

func TestListCertsFromURLPEM(t *testing.T) {
	t.Parallel()

	pem, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(pem); err != nil {
			t.Errorf("write pem: %v", err)
		}
	}))
	defer ts.Close()

	out := filepath.Join(t.TempDir(), "count.txt")
	err = ListCertsFromURL(ts.URL, &ui.Config{Count: true, Outfile: out})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "1\n" {
		t.Fatalf("count = %q", got)
	}
}

func TestListCertsFromURLDER(t *testing.T) {
	t.Parallel()

	pemBytes, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || len(block.Bytes) == 0 {
		t.Fatal("no DER certificate in testdata/example.crt")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(block.Bytes); err != nil {
			t.Errorf("write der: %v", err)
		}
	}))
	defer ts.Close()

	out := filepath.Join(t.TempDir(), "count.txt")
	err = ListCertsFromURL(ts.URL, &ui.Config{Count: true, Outfile: out})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "1\n" {
		t.Fatalf("count = %q", got)
	}
}

func gzipBytes(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGunzipSuffixName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		{in: "/tmp/bundle.gz", want: "/tmp/bundle.gz"},
		{in: "https://example.com/bundle.gz", want: "/bundle.gz"},
		{in: "https://example.com/bundle.gz?token=1", want: "/bundle.gz"},
		{in: "https://example.com#bundle.gz", want: ""},
		{in: "https://example.com/#bundle.gz", want: "/"},
		{in: "https://example.com/certs.pem#bundle.gz", want: "/certs.pem"},
		{in: "https://example.com/bundle.gz#frag", want: "/bundle.gz"},
	}
	for _, tc := range cases {
		if got := gunzipSuffixName(tc.in); got != tc.want {
			t.Errorf("gunzipSuffixName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestGunzipErrorKeepsPercentFileName(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "100%.gz")
	if err := os.WriteFile(path, []byte("not gzip"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := gunzipIfNeeded(path, []byte("not gzip"))
	if err == nil {
		t.Fatal("expected gzip error")
	}
	msg := err.Error()
	if !strings.Contains(msg, path) || !strings.Contains(msg, "gzip") {
		t.Fatalf("error = %q", msg)
	}
	if strings.Contains(msg, "invalid URL") {
		t.Fatalf("file path was redacted as a URL: %q", msg)
	}

	out := filepath.Join(t.TempDir(), "count.txt")
	err = ListCertsFromFile(path, &ui.Config{Count: true, Outfile: out})
	if err == nil {
		t.Fatal("expected ListCertsFromFile gzip error")
	}
	msg = err.Error()
	if !strings.Contains(msg, path) || strings.Contains(msg, "invalid URL") {
		t.Fatalf("ListCertsFromFile error = %q", msg)
	}
}

func TestListCertsFromURLGzip(t *testing.T) {

	t.Parallel()

	pem, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	gzPEM := gzipBytes(t, pem)
	certdataGZ, err := os.ReadFile("../../testdata/certdata.txt.gz")
	if err != nil {
		t.Fatal(err)
	}

	fileCountOut := filepath.Join(t.TempDir(), "file-count.txt")
	if err := ListCertsFromFile("../../testdata/certdata.txt.gz", &ui.Config{Count: true, Outfile: fileCountOut}); err != nil {
		t.Fatal(err)
	}
	wantCertdata, err := os.ReadFile(fileCountOut)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("magic without .gz", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			if _, err := w.Write(gzPEM); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		out := filepath.Join(t.TempDir(), "count.txt")
		if err := ListCertsFromURL(ts.URL+"/bundle", &ui.Config{Count: true, Outfile: out}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "1\n" {
			t.Fatalf("count = %q", got)
		}
	})

	t.Run("certdata.txt.gz", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/certdata.txt.gz" {
				http.NotFound(w, r)
				return
			}
			if _, err := w.Write(certdataGZ); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		out := filepath.Join(t.TempDir(), "count.txt")
		if err := ListCertsFromURL(ts.URL+"/certdata.txt.gz?token=1", &ui.Config{Count: true, Outfile: out}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(wantCertdata) {
			t.Fatalf("count = %q want %q", got, wantCertdata)
		}
	})

	t.Run("invalid gzip", func(t *testing.T) {
		body := append([]byte{0x1f, 0x8b}, []byte("not gzip")...)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := w.Write(body); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		err := ListCertsFromURL(ts.URL+"/bad.gz", &ui.Config{Count: true})
		if err == nil {
			t.Fatal("expected gzip error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "gzip") || !strings.Contains(msg, ts.URL+"/bad.gz") {
			t.Fatalf("error = %q", msg)
		}
		if strings.Contains(msg, "no PEM/DER certificates") {
			t.Fatalf("gzip failure reported as missing certs: %q", msg)
		}
	})

	t.Run("decompressed size cap", func(t *testing.T) {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(bytes.Repeat([]byte("A"), 200)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		src := "https://example.com/bomb.gz?token=secret"
		_, err := gunzipWithLimit(src, buf.Bytes(), 64)
		if err == nil {
			t.Fatal("expected decompressed size cap error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "https://example.com/bomb.gz") || !strings.Contains(msg, "decompressed size exceeds") || !strings.Contains(msg, "64") {
			t.Fatalf("error = %q", msg)
		}
		if strings.Contains(msg, "secret") {
			t.Fatalf("error leaked query: %q", msg)
		}
	})

	t.Run("fragment is not a .gz suffix", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := w.Write(pem); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		out := filepath.Join(t.TempDir(), "count.txt")
		if err := ListCertsFromURL(ts.URL+"#bundle.gz", &ui.Config{Count: true, Outfile: out}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "1\n" {
			t.Fatalf("count = %q", got)
		}
	})

	t.Run("content-encoding gzip plain pem at .gz path", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			if _, err := w.Write(gzPEM); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		out := filepath.Join(t.TempDir(), "count.txt")
		if err := ListCertsFromURL(ts.URL+"/bundle.gz", &ui.Config{Count: true, Outfile: out}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "1\n" {
			t.Fatalf("count = %q", got)
		}
	})

	t.Run("content-encoding gzip of a gzip file", func(t *testing.T) {
		double := gzipBytes(t, gzPEM)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			if _, err := w.Write(double); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		defer ts.Close()

		out := filepath.Join(t.TempDir(), "count.txt")
		if err := ListCertsFromURL(ts.URL+"/bundle.gz", &ui.Config{Count: true, Outfile: out}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "1\n" {
			t.Fatalf("count = %q", got)
		}
	})
}

func TestListCertsFromURLNotBundle(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
	}{
		{name: "html", body: "<!DOCTYPE html><html><body>not a certificate</body></html>"},
		{name: "text", body: "not a certificate bundle"},
		{name: "empty", body: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := tc.body
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if _, err := io.WriteString(w, body); err != nil {
					t.Errorf("write body: %v", err)
				}
			}))
			defer ts.Close()

			for _, count := range []bool{false, true} {
				out := filepath.Join(t.TempDir(), "out.txt")
				err := ListCertsFromURL(ts.URL, &ui.Config{Count: count, Outfile: out})
				if err == nil {
					t.Fatal("expected error")
				}
				msg := err.Error()
				if !strings.Contains(msg, "no PEM/DER certificates at "+ts.URL) {
					t.Fatalf("error = %q", msg)
				}
				u, perr := url.Parse(ts.URL)
				if perr != nil {
					t.Fatal(perr)
				}
				wantHint := "trustprune chain " + u.Hostname() + " --remote"
				if tc.name == "html" {
					if !strings.Contains(msg, wantHint) {
						t.Fatalf("error = %q, want %q", msg, wantHint)
					}
				} else if strings.Contains(msg, "for a site chain use") {
					t.Fatalf("chain hint on non-HTML body: %q", msg)
				}
				if strings.Contains(msg, "no certificates to display") {
					t.Fatalf("fell through to empty list: %q", msg)
				}
				if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
					t.Fatalf("list wrote output for a non-bundle (count=%v): %v", count, statErr)
				}
			}
		})
	}
}

func TestListCertsFromURLReturnsError(t *testing.T) {
	t.Parallel()
	err := ListCertsFromURL("http://127.0.0.1:1/", &ui.Config{Count: true})
	if err == nil {
		t.Fatal("expected dial error, got nil")
	}
	if strings.Contains(err.Error(), "no PEM/DER certificates at") {
		t.Fatalf("dial failure reported as an empty bundle: %v", err)
	}
}

func TestListCertsFromURLNewRequestDoesNotLeakSecrets(t *testing.T) {
	t.Parallel()
	const password, token = "s3cret-url", "s3cret-token"
	u := &url.URL{
		Scheme:   "https",
		User:     url.UserPassword("alice", password),
		Host:     "bad host",
		Path:     "/ca.pem",
		RawQuery: "token=" + token,
	}
	err := ListCertsFromURL(u.String(), &ui.Config{Count: true})
	if err == nil {
		t.Fatal("expected request error")
	}
	msg := err.Error()
	if strings.Contains(msg, password) || strings.Contains(msg, token) {
		t.Fatalf("secret leaked: %q", msg)
	}
	if !strings.Contains(msg, "unable to create request") {
		t.Fatalf("error = %q", msg)
	}
}

func TestListCertsFromURLTransportRedactsEncodedQuery(t *testing.T) {
	t.Parallel()
	const password, token = "s3cret-url", "secret/value"
	u, err := url.Parse("http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("alice", password)
	u.RawQuery = "token=" + url.QueryEscape(token)
	if !strings.Contains(u.RawQuery, "%2F") && !strings.Contains(u.RawQuery, "%2f") {
		t.Fatalf("expected encoded query, got %q", u.RawQuery)
	}
	err = ListCertsFromURL(u.String(), &ui.Config{Count: true})
	if err == nil {
		t.Fatal("expected dial error")
	}
	msg := err.Error()
	for _, secret := range []string{password, token, "secret%2Fvalue", "secret%2fvalue"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("secret %q leaked: %q", secret, msg)
		}
	}
	if !strings.Contains(msg, "token=xxxxx") {
		t.Fatalf("query not redacted: %q", msg)
	}
}

func TestListCertsFromURLTransportKeepsHostWithShortQuery(t *testing.T) {
	t.Parallel()
	err := ListCertsFromURL("http://127.0.0.1:1/?token=1", &ui.Config{Count: true})
	if err == nil {
		t.Fatal("expected dial error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "127.0.0.1:1") {
		t.Fatalf("host was rewritten: %q", msg)
	}
	if strings.Contains(msg, "token=1") {
		t.Fatalf("query not redacted: %q", msg)
	}
}

func TestListURLNoCertsError(t *testing.T) {
	t.Parallel()
	html := []byte("<!DOCTYPE html><html><body>not a certificate</body></html>")
	err := listURLNoCertsError("https://example.com/bundle.pem", html)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "no PEM/DER certificates at https://example.com/bundle.pem") {
		t.Fatalf("error = %q", msg)
	}
	if !strings.Contains(msg, "trustprune chain example.com --remote") {
		t.Fatalf("error = %q", msg)
	}
	if strings.Contains(msg, "no certificates to display") {
		t.Fatalf("error = %q", msg)
	}

	err = listURLNoCertsError("https://example.com/bundle.pem", []byte("not a certificate bundle"))
	if err == nil {
		t.Fatal("expected error")
	}
	msg = err.Error()
	if !strings.Contains(msg, "no PEM/DER certificates at https://example.com/bundle.pem") {
		t.Fatalf("error = %q", msg)
	}
	if strings.Contains(msg, "for a site chain use") {
		t.Fatalf("chain hint on non-HTML body: %q", msg)
	}

	err = listURLNoCertsError(":", html)
	if err == nil {
		t.Fatal("expected error")
	}
	msg = err.Error()
	if !strings.Contains(msg, "no PEM/DER certificates at") {
		t.Fatalf("error = %q", msg)
	}
	if strings.Contains(msg, "no PEM/DER certificates at :") {
		t.Fatalf("raw unparseable URL printed: %q", msg)
	}
	if !strings.Contains(msg, "trustprune chain <host> --remote") {
		t.Fatalf("unparseable URL should keep the placeholder: %q", msg)
	}
}

func TestListCertsFromURLHTTPStatus(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		if _, err := io.WriteString(w, "<!DOCTYPE html><html><body>404</body></html>"); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(ts.Close)

	err := ListCertsFromURL(ts.URL, &ui.Config{Count: true})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "response status 404") {
		t.Fatalf("error = %q, want HTTP 404 status", msg)
	}
	if strings.Contains(msg, "no PEM/DER certificates") {
		t.Fatalf("404 reported as missing certificates: %q", msg)
	}
	if strings.Contains(msg, "for a site chain use") {
		t.Fatalf("chain hint on HTTP error: %q", msg)
	}
}

func TestListCertsFromURLRedactsErrorSecrets(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		if _, err := io.WriteString(w, "missing"); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(ts.Close)

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	const password, token = "s3cret-url", "s3cret-token"
	u.User = url.UserPassword("alice", password)
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()

	err = ListCertsFromURL(u.String(), &ui.Config{Count: true})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if strings.Contains(msg, password) || strings.Contains(msg, token) {
		t.Fatalf("secret leaked: %q", msg)
	}
	if !strings.Contains(msg, "alice") || !strings.Contains(msg, "xxxxx") {
		t.Fatalf("redacted URL = %q", msg)
	}
	if !strings.Contains(msg, "token=xxxxx") {
		t.Fatalf("query not redacted: %q", msg)
	}
	if !strings.Contains(msg, "response status 404") {
		t.Fatalf("error = %q, want HTTP 404 status", msg)
	}
}

func TestListCertsFromURLHTMLHint(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, "<!DOCTYPE html><html><body>not a certificate</body></html>"); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(ts.Close)

	err := ListCertsFromURL(ts.URL, &ui.Config{})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	u, perr := url.Parse(ts.URL)
	if perr != nil {
		t.Fatal(perr)
	}
	if !strings.Contains(msg, "no PEM/DER certificates at "+ts.URL) {
		t.Fatalf("error = %q", msg)
	}
	if !strings.Contains(msg, "trustprune chain "+u.Hostname()+" --remote") {
		t.Fatalf("missing chain hint: %q", msg)
	}
}

func TestListCertsForAppWithFileMissingStore(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing.pem")
	err := ListCertsForAppWithFile("certifi", missing, &ui.Config{Count: true})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("got %v", err)
	}
}

func TestListCertsForAppOkularReportsBackend(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CONFIG_DIRS", t.TempDir())
	t.Setenv("POPPLER_SIGNATURE_BACKEND", "")
	t.Setenv("APPDATA", "")
	t.Setenv("MOZ_LEGACY_HOME", "")

	cfgDir := filepath.Join(home, ".config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(cfgDir, "okular-generator-popplerrc")
	if err := os.WriteFile(rc, []byte("[Signatures]\nSignatureBackend=GPG\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := ListCertsForApp("okular", &ui.Config{Count: true})
	if !errors.Is(err, store.ErrOkularGPG) {
		t.Fatalf("GPG list: %v", err)
	}

	custom := filepath.Join(t.TempDir(), "okular-nssdb")
	if err := os.MkdirAll(custom, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(custom, "cert9.db"), []byte("certdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rc, []byte("[Signatures]\nSignatureBackend=NSS\nUseDefaultCertDB=false\nDBCertificatePath="+custom+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.ForApp("okular")
	if err != nil {
		t.Fatal(err)
	}
	info := st.GetInfo()
	if info == nil || info.Path != custom {
		t.Fatalf("list meta path %#v, want %q", info, custom)
	}
}

func TestListCertsForAppReturnsStoreError(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("ssl store is available on darwin")
	}
	err := ListCertsForApp("ssl", &ui.Config{Count: true})
	if err == nil || !strings.Contains(err.Error(), "Darwin") {
		t.Fatalf("got %v", err)
	}
}

func TestListCertsForAppPlatformOSName(t *testing.T) {
	got, err := store.ForApp(runtime.GOOS)
	if err != nil {
		t.Fatalf("ForApp(%s): %v", runtime.GOOS, err)
	}
	gi, wi := got.GetInfo(), store.Platform().GetInfo()
	if gi == nil || wi == nil || gi.Name != wi.Name || gi.Path != wi.Path || gi.Version != wi.Version {
		t.Fatalf("ForApp(%s) info %#v, platform %#v", runtime.GOOS, gi, wi)
	}
}

func TestListURLSourceRedactsUserinfo(t *testing.T) {
	t.Parallel()
	got := listURLSource("https://alice:s3cret-url@example.com/bundle.pem?token=s3cret-token")
	if strings.Contains(got, "s3cret-url") || strings.Contains(got, "s3cret-token") {
		t.Fatalf("secret leaked: %q", got)
	}
	if !strings.Contains(got, "xxxxx") || !strings.Contains(got, "alice") {
		t.Fatalf("redacted URL = %q", got)
	}
	if !strings.Contains(got, "token=xxxxx") {
		t.Fatalf("query not redacted: %q", got)
	}
}

func TestListCertsFromURLJSONStoreAndPath(t *testing.T) {
	t.Parallel()
	pem, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(pem); err != nil {
			t.Errorf("write pem: %v", err)
		}
	}))
	t.Cleanup(ts.Close)

	out := filepath.Join(t.TempDir(), "certs.json")
	if err := ListCertsFromURL(ts.URL, &ui.Config{Format: "json", Outfile: out}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Store string `json:"store"`
		Path  string `json:"path"`
	}
	if err := json.Unmarshal(got, &rows); err != nil {
		t.Fatalf("json: %v\n%s", err, got)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows", len(rows))
	}
	if rows[0].Store != "url" {
		t.Fatalf("store = %q, want url", rows[0].Store)
	}
	if rows[0].Path != ts.URL {
		t.Fatalf("path = %q, want %q", rows[0].Path, ts.URL)
	}
}

func TestListCertsFromURLJSONRedactsUserinfo(t *testing.T) {
	t.Parallel()
	pem, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(pem); err != nil {
			t.Errorf("write pem: %v", err)
		}
	}))
	t.Cleanup(ts.Close)

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	const password = "s3cret-url"
	u.User = url.UserPassword("alice", password)
	out := filepath.Join(t.TempDir(), "certs.json")
	if err := ListCertsFromURL(u.String(), &ui.Config{Format: "json", Outfile: out}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), password) {
		t.Fatalf("password leaked:\n%s", got)
	}
	var rows []struct {
		Store string `json:"store"`
		Path  string `json:"path"`
	}
	if err := json.Unmarshal(got, &rows); err != nil {
		t.Fatalf("json: %v\n%s", err, got)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows", len(rows))
	}
	if rows[0].Store != "url" {
		t.Fatalf("store = %q, want url", rows[0].Store)
	}
	if !strings.Contains(rows[0].Path, "xxxxx") || !strings.Contains(rows[0].Path, "alice") {
		t.Fatalf("path = %q", rows[0].Path)
	}
}

func TestListCertsFromURLVerbosePath(t *testing.T) {
	t.Parallel()
	pem, err := os.ReadFile("../../testdata/example.crt")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(pem); err != nil {
			t.Errorf("write pem: %v", err)
		}
	}))
	t.Cleanup(ts.Close)

	out := filepath.Join(t.TempDir(), "table.txt")
	cfg := &ui.Config{Format: ui.DefaultFormat(), UI: ui.DefaultUI(), Verbose: true, Outfile: out}
	if err := ListCertsFromURL(ts.URL, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if strings.Contains(text, "PATH: -") {
		t.Fatalf("verbose path still empty:\n%s", text)
	}
	if !strings.Contains(text, "PATH: "+ts.URL) {
		t.Fatalf("missing PATH line:\n%s", text)
	}
}
