// Copyright 2018 Adam Shannon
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

package cmd

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/httputil"
	"github.com/adamdecaf/trustprune/pkg/store"
	"github.com/adamdecaf/trustprune/pkg/ui"
)

var (
	maxDownloadSize int64 = 10 * 1024 * 1024 // bytes

	// maxGunzipSize is the decompressed-size cap for list --file and
	// list --url gzip input. testdata/certdata.txt.gz is about 1.3 MiB
	// uncompressed; 32 MiB leaves room for that file to grow.
	maxGunzipSize int64 = 32 * 1024 * 1024
)

// ListCertsFromFile finds certificates at the given filepath
// and lists them according to the ui/format options. A directory is
// treated as a pulled Android cacerts folder of <hash>.0 PEM or DER
// files, including .crt, .cer, or .der exports of user-installed CAs.
// A regular file may be PEM, DER, an Apple configuration profile
// (.mobileconfig: unsigned XML or a signed CMS/PKCS#7 wrapper), Mozilla certdata.txt, or gzip compressed
// (a .gz suffix or a gzip magic header). A file that
// cannot be parsed is an error that names the path, including when
// --count is set.
func ListCertsFromFile(where string, cfg *ui.Config) error {
	st, err := os.Stat(where)
	if err != nil {
		return err
	}
	var certs []*x509.Certificate
	if st.IsDir() {
		certs, err = certutil.FromAndroidDir(where)
		if err != nil {
			return err
		}
	} else {
		var bs []byte
		bs, err = os.ReadFile(where)
		if err != nil {
			return err
		}
		bs, err = gunzipIfNeeded(where, bs)
		if err != nil {
			return err
		}
		certs, err = certutil.Decode(bs)
		if err != nil {
			return fmt.Errorf("read %s: %w", where, err)
		}
		if len(certs) == 0 {
			return listFileNoCertsError(where)
		}
	}
	if cfg != nil {
		c := *cfg
		c.SourcePath = where
		cfg = &c
	}
	return ui.ListCertificatesWithMeta(ui.Meta{Name: "file"}, certs, cfg)
}

// listFileNoCertsError is used when --file was a regular file with no
// parseable certificates. The message names that path. It is returned
// even when --count is set, so scripts do not treat a parse failure as
// a successful empty list.
func listFileNoCertsError(where string) error {
	return fmt.Errorf("no certificates in %s", where)
}

// gunzipIfNeeded decompresses body when the source name ends in .gz or
// the bytes start with a gzip magic header. For a URL, the parsed path
// (not the query or fragment) is used for the suffix check. Other
// bodies are returned unchanged. Decompression stops and returns an
// error naming path when the uncompressed size would exceed
// maxGunzipSize. File paths are kept as given in errors; URL sources
// are redacted.
func gunzipIfNeeded(path string, body []byte) ([]byte, error) {
	return gunzipWithLimit(path, body, maxGunzipSize)
}

// gunzipURLBody is gunzipIfNeeded for a list --url body. When
// alreadyUncompressed is true, Go already decoded Content-Encoding:
// gzip, so only a gzip magic header triggers a second decompress;
// a .gz URL path is not enough.
func gunzipURLBody(path string, body []byte, alreadyUncompressed bool) ([]byte, error) {
	return gunzipBody(path, body, maxGunzipSize, !alreadyUncompressed)
}

func gunzipSuffixName(path string) string {
	if strings.Contains(path, "://") {
		if u, err := url.Parse(path); err == nil {
			return u.Path
		}
	}
	return path
}

func gunzipDisplayName(path string) string {
	if strings.Contains(path, "://") {
		return httputil.RedactURL(path)
	}
	return path
}

func gunzipWithLimit(path string, body []byte, limit int64) ([]byte, error) {
	return gunzipBody(path, body, limit, true)
}

func gunzipBody(path string, body []byte, limit int64, useSuffix bool) ([]byte, error) {
	display := gunzipDisplayName(path)
	gzipName := useSuffix && strings.HasSuffix(strings.ToLower(gunzipSuffixName(path)), ".gz")
	gzipMagic := len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b
	if !gzipName && !gzipMagic {
		return body, nil
	}
	r, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("gzip %s: %w", display, err)
	}
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	cerr := r.Close()
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("gzip %s: decompressed size exceeds %d byte limit", display, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("gzip %s: %w", display, err)
	}
	if cerr != nil {
		return nil, fmt.Errorf("gzip %s: %w", display, cerr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("gzip %s is empty", display)
	}
	return out, nil
}

// ListCertsFromURL downloads a certificate bundle and lists the
// certificates. The body is decoded the same way as list --file: PEM,
// DER, an Apple configuration profile, or Mozilla certdata.txt, and
// gzip is decompressed when the body has a gzip magic header or the
// URL path ends in .gz. If the transport already decoded
// Content-Encoding: gzip, only the magic header is used. The
// decompressed size is capped at maxGunzipSize. This does not dial
// the host for a TLS handshake. A
// response that parses to zero certificates is an error, including
// when --count is set.
func ListCertsFromURL(where string, cfg *ui.Config) (err error) {
	req, err := http.NewRequest("GET", where, nil)
	if err != nil {
		// Do not wrap the raw parse error: it quotes the original URL.
		return fmt.Errorf("unable to create request for %s", httputil.RedactURL(where))
	}
	req.Close = true

	resp, err := httputil.New().Do(req)
	if resp != nil && resp.Body != nil {
		defer func() {
			cerr := resp.Body.Close()
			if err == nil {
				err = listURLClientError(where, cerr)
			}
		}()
	}
	if err != nil {
		return listURLClientError(where, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: response status %s", httputil.RedactURL(where), resp.Status)
	}

	// read out certs
	r := io.LimitReader(resp.Body, maxDownloadSize)
	bs, err := io.ReadAll(r)
	if err != nil {
		return listURLClientError(where, err)
	}
	bs, err = gunzipURLBody(where, bs, resp.Uncompressed)
	if err != nil {
		return err
	}
	certs, err := certutil.Decode(bs)
	if err != nil {
		return err
	}
	if len(certs) == 0 {
		return listURLNoCertsError(where, bs)
	}
	path := listURLSource(where)
	if cfg != nil {
		c := *cfg
		c.SourcePath = path
		cfg = &c
	} else {
		cfg = &ui.Config{SourcePath: path}
	}
	return ui.ListCertificatesWithMeta(ui.Meta{Name: "url", Path: path}, certs, cfg)
}

// listURLSource is the URL shown as JSON path and verbose PATH.
// Userinfo passwords and query values are masked with httputil.RedactURL,
// the same way allowlist fetch errors redact URLs. A value that cannot
// be parsed is replaced so the raw string is not printed.
func listURLSource(ref string) string {
	return httputil.RedactURL(ref)
}

// listURLClientError returns a transport or read error that does not
// print the request URL's userinfo password or query values. For a
// *url.Error, the URL field is replaced with the redacted URL and the
// original Op and Err are kept so errors.Is and errors.As still work.
// Other errors are rewritten with the redacted URL; the underlying
// text is included only when it does not contain those secrets.
func listURLClientError(where string, err error) error {
	if err == nil {
		return nil
	}
	redacted := httputil.RedactURL(where)
	var ue *url.Error
	if errors.As(err, &ue) {
		out := *ue
		out.URL = redacted
		return &out
	}
	if listURLErrorTextSafe(where, err.Error()) {
		return fmt.Errorf("%s: %s", redacted, err.Error())
	}
	return fmt.Errorf("%s: request failed", redacted)
}

func listURLErrorTextSafe(where, msg string) bool {
	if where != "" && strings.Contains(msg, where) {
		return false
	}
	u, err := url.Parse(where)
	if err != nil {
		return true
	}
	if u.User != nil {
		if pass, ok := u.User.Password(); ok && pass != "" && strings.Contains(msg, pass) {
			return false
		}
	}
	if u.RawQuery != "" && strings.Contains(msg, u.RawQuery) {
		return false
	}
	for _, vs := range u.Query() {
		for _, v := range vs {
			if v != "" && strings.Contains(msg, v) {
				return false
			}
		}
	}
	return true
}

// listURLNoCertsError is used when --url downloaded a 200 body with no
// certificates. The message names the redacted URL. The chain hint is
// included only when the body looks like HTML, using the host when the
// URL can be parsed.
func listURLNoCertsError(where string, body []byte) error {
	src := httputil.RedactURL(where)
	if !looksLikeHTML(body) {
		return fmt.Errorf("no PEM/DER certificates at %s", src)
	}
	hint := "trustprune chain <host> --remote"
	if u, err := url.Parse(where); err == nil {
		if host := strings.TrimSpace(u.Hostname()); host != "" {
			hint = "trustprune chain " + host + " --remote"
		}
	}
	return fmt.Errorf("no PEM/DER certificates at %s; for a site chain use: %s", src, hint)
}

func looksLikeHTML(body []byte) bool {
	s := strings.ToLower(strings.TrimSpace(string(body)))
	return strings.HasPrefix(s, "<!doctype html") || strings.Contains(s, "<html")
}

// ListCertsForPlatform finds certs for the given platform.
// The supported platforms can be found in the readme. They're compiled in
// with build flags in the `certs/find_*.go` files.
func ListCertsForPlatform(cfg *ui.Config) error {
	st := store.Platform()
	certificates, err := st.List(&store.ListOptions{
		Trusted: true,
	})
	if err != nil {
		return err
	}
	meta := createMeta(st)
	return ui.ListCertificatesWithMeta(meta, certificates, cfg)
}

// ListCertsForApp finds certs for the given app.
// The supported applications are listed in the readme. This includes
// non-traditional applications like NSS.
// --app acrobat prints a read-only trust settings report instead of
// certificates. When Acrobat is not installed the error wraps
// store.ErrStoreNotFound and the command exits 1, like any other app.
func ListCertsForApp(app string, cfg *ui.Config) error {
	if strings.ToLower(app) == "acrobat" {
		return listAcrobatTrustReport(cfg)
	}
	st, err := store.ForApp(app)
	if err != nil {
		return err
	}

	certificates, err := st.List(&store.ListOptions{
		Trusted: true,
	})
	if err != nil {
		return err
	}

	// Output the certificates
	meta := createMeta(st)
	return ui.ListCertificatesWithMeta(meta, certificates, cfg)
}

func listAcrobatTrustReport(cfg *ui.Config) error {
	text, err := store.AcrobatTrustReport()
	if err != nil {
		return err
	}
	return ui.WriteConfiguredText(cfg, text)
}

func createMeta(st store.Informer) ui.Meta {
	info := st.GetInfo()
	if info == nil {
		return ui.Meta{}
	}
	return ui.Meta{
		Name:    info.Name,
		Version: info.Version,
		Path:    info.Path,
	}
}

// ListCertsForAppWithFile lists certificates for app, optionally overriding the
// trust-store path with storePath (java keystore, certifi bundle, or poppler
// NSS directory). The parameter name is historical: callers pass the CLI
// --store path. List output includes that path.
func ListCertsForAppWithFile(app, storePath string, cfg *ui.Config) error {
	if strings.ToLower(app) == "acrobat" && strings.TrimSpace(storePath) == "" {
		return listAcrobatTrustReport(cfg)
	}
	st, err := store.ForAppWithStore(app, storePath)
	if err != nil {
		return err
	}

	certificates, err := st.List(&store.ListOptions{
		Trusted: true,
	})
	if err != nil {
		return err
	}
	meta := createMeta(st)
	return ui.ListCertificatesWithMeta(meta, certificates, cfg)
}

// ListCertsInRoot lists certificates from an offline root filesystem directory.
// An empty app selects the offline Linux platform store.
func ListCertsInRoot(app, root, keystore string, cfg *ui.Config) error {
	st, err := store.ForAppInRootStore(app, root, keystore)
	if err != nil {
		return err
	}
	defer func() { _ = store.CloseOfflineRoot(st) }()
	certificates, err := st.List(&store.ListOptions{
		Trusted: true,
	})
	if err != nil {
		return err
	}
	meta := createMeta(st)
	return ui.ListCertificatesWithMeta(meta, certificates, cfg)
}
