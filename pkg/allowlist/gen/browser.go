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
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/adamdecaf/trustprune/pkg/file"
	"time"

	"github.com/adamdecaf/trustprune/pkg/certutil"
	"github.com/adamdecaf/trustprune/pkg/store"
)

type getter func() ([]*url.URL, error)

var (
	// browserNames are the browsers with a certificate store to list in
	// BrowserCAs. Chromium-family browsers share the platform trust store
	// that chrome reports.
	browserNames = []string{"chrome", "firefox", "safari"}

	// Don't collect history items older than this threshold
	oldestBrowserHistoryItemDate time.Time
)

func init() {
	t, err := time.ParseDuration(fmt.Sprintf("-%dh", 90*24)) // 90 days * 24 hours
	if err != nil {
		panic(err) //nolint:forbidigo
	}
	oldestBrowserHistoryItemDate = time.Now().Add(t)
}

func FromAllBrowsers() ([]*url.URL, error) {
	return fromAllBrowsers(&HistoryLog{})
}

// FromAllBrowsersWithLog is FromAllBrowsers and records what each browser
// history reader searched, read, and dropped in log.
func FromAllBrowsersWithLog(log *HistoryLog) ([]*url.URL, error) {
	return fromAllBrowsers(log)
}

func fromAllBrowsers(log *HistoryLog) ([]*url.URL, error) {
	getters := browserGettersWithLog(log)
	var acc []*url.URL
	mu := sync.Mutex{}
	wg := sync.WaitGroup{}
	wg.Add(len(getters))

	for i := range getters {
		go func(i int) {
			urls, _ := getters[i]()
			mu.Lock()
			acc = append(acc, urls...)
			mu.Unlock()
			wg.Done()
		}(i)
	}

	wg.Wait()

	if len(acc) == 0 {
		if details := EmptyHistoryDetails(log.Reports()); details != "" {
			return acc, fmt.Errorf("no browser history found (%s)", details)
		}
		return acc, errors.New("no browser history found")
	}
	return distinct(acc), nil
}

// browserGettersWithLog lists the history readers of every browser,
// recording into log.
func browserGettersWithLog(log *HistoryLog) []getter {
	getters := []getter{
		func() ([]*url.URL, error) { return firefoxWithLog(log) },
		func() ([]*url.URL, error) { return safariWithLog(log) },
	}
	for _, b := range chromiumBrowsers {
		getters = append(getters, func() ([]*url.URL, error) {
			return chromiumURLsWithLog(b, runtime.GOOS, file.HomeDir(), os.Getenv, log)
		})
	}
	return getters
}

func BrowserCAs() ([]*x509.Certificate, error) {
	return browserCAs(store.ForApp)
}

// browserCAs lists the trusted roots of each browser store forApp returns.
// A browser with no store on this machine is skipped.
func browserCAs(forApp func(string) (store.Store, error)) ([]*x509.Certificate, error) {
	pool := certutil.Pool{}
	for i := range browserNames {
		st, err := forApp(browserNames[i])
		if err != nil {
			if debug {
				fmt.Printf("DEBUG: error getting hard-coded browser %s, err=%v\n", browserNames[i], err)
			}
			continue
		}
		certs, err := st.List(&store.ListOptions{
			Trusted: true,
		})
		if err != nil {
			// A browser that is not installed has no store to read. Skip it
			// without a message unless DEBUG is set.
			if debug {
				fmt.Printf("DEBUG: skipping %s trust store, err=%v\n", browserNames[i], err)
			}
			continue
		}
		pool.AddCertificates(certs)
	}
	return pool.GetCertificates(), nil
}

func FromBrowser(name string) (urls []*url.URL, err error) {
	return fromBrowser(name, nil)
}

// FromBrowserWithLog is FromBrowser and records what the history reader
// searched, read, and dropped in log.
func FromBrowserWithLog(name string, log *HistoryLog) (urls []*url.URL, err error) {
	return fromBrowser(name, log)
}

func fromBrowser(name string, log *HistoryLog) (urls []*url.URL, err error) {
	if b, ok := chromiumBrowserByName(name); ok {
		urls, err = chromiumURLsWithLog(b, runtime.GOOS, file.HomeDir(), os.Getenv, log)
		return distinct(urls), err
	}
	switch strings.ToLower(name) {
	case "firefox":
		urls, err = firefoxWithLog(log)
	case "safari":
		urls, err = safariWithLog(log)
	}
	return distinct(urls), err
}

// distinct returns an array with each url included only once
// URL fragments are removed
func distinct(urls []*url.URL) []*url.URL {
	if len(urls) == 0 {
		return nil
	}

	out := make(map[string]*url.URL)

	// add each url (key: url.URL.Host, value: *url.URL)
	for i := range urls {
		urls[i].Fragment = "" // drop fragment
		if _, exists := out[urls[i].Host]; !exists {
			out[urls[i].Host] = urls[i]
		}
	}

	// Build result from `out`
	var results []*url.URL
	for _, u := range out {
		results = append(results, u)
	}
	return results
}
