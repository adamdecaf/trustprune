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

package webscan

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Pacer blocks until the next host may start, or returns ctx.Err() when ctx is
// cancelled first.
type Pacer func(ctx context.Context) error

// NewPacer returns a Pacer that releases at most perSecond starts per second,
// evenly spaced, with no burst. perSecond <= 0 returns nil, which means
// unlimited.
func NewPacer(perSecond float64) Pacer {
	if perSecond <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / perSecond)
	if interval <= 0 {
		return nil
	}
	var (
		mu   sync.Mutex
		next time.Time
	)
	return func(ctx context.Context) error {
		mu.Lock()
		now := time.Now()
		at := next
		if at.Before(now) {
			at = now
		}
		next = at.Add(interval)
		mu.Unlock()
		wait := time.Until(at)
		if wait <= 0 {
			return ctx.Err()
		}
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
}

// RunScan scans hosts with up to workers concurrent calls to scan. It stops
// assigning new hosts when ctx is cancelled or persist fails, waits for
// in-flight work, and persists any buffered results. every controls how often persist is called;
// a value less than 1 is treated as 1. persist may be nil.
//
// The returned slice is in completion order. If the context is cancelled,
// results collected so far are still returned along with ctx.Err().
func RunScan(ctx context.Context, hosts []string, workers int, scan func(string) HostResult, persist func([]HostResult) error, every int) ([]HostResult, error) {
	return RunScanPaced(ctx, hosts, workers, nil, scan, persist, every)
}

// RunScanPaced is RunScan with a Pacer that gates each host before it is
// handed to a worker. A nil pace means unlimited. Pacing applies to starts,
// so at most workers handshakes are in flight and at most the paced rate
// begin per second.
func RunScanPaced(ctx context.Context, hosts []string, workers int, pace Pacer, scan func(string) HostResult, persist func([]HostResult) error, every int) ([]HostResult, error) {
	if workers < 1 {
		return nil, fmt.Errorf("workers must be at least 1")
	}
	if scan == nil {
		return nil, fmt.Errorf("scan function is required")
	}
	if every < 1 {
		every = 1
	}
	if ctx == nil {
		ctx = context.Background()
	}

	jobs := make(chan string)
	assignCtx, stopAssign := context.WithCancel(ctx)
	defer stopAssign()
	var (
		mu      sync.Mutex
		all     []HostResult
		pending []HostResult
		persErr error
	)
	flush := func(force bool) {
		if persist == nil || persErr != nil {
			return
		}
		if !force && len(pending) < every {
			return
		}
		if len(pending) == 0 {
			return
		}
		batch := append([]HostResult(nil), pending...)
		if err := persist(batch); err != nil {
			persErr = err
			// Stop handing out new hosts. Workers already running finish,
			// and the caller gets this error.
			stopAssign()
			return
		}
		pending = pending[:0]
	}

	var wg sync.WaitGroup
	if workers > len(hosts) && len(hosts) > 0 {
		workers = len(hosts)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				res := scan(host)
				if res.Host == "" {
					res.Host = host
				}
				mu.Lock()
				all = append(all, res)
				pending = append(pending, res)
				flush(false)
				mu.Unlock()
			}
		}()
	}

	var assignErr error
loop:
	for _, host := range hosts {
		if pace != nil {
			if err := pace(assignCtx); err != nil {
				assignErr = ctx.Err()
				if assignErr == nil {
					assignErr = err
				}
				break loop
			}
		}
		select {
		case <-assignCtx.Done():
			assignErr = ctx.Err()
			break loop
		case jobs <- host:
		}
	}
	close(jobs)
	wg.Wait()

	mu.Lock()
	flush(true)
	out := append([]HostResult(nil), all...)
	err := persErr
	mu.Unlock()
	if err != nil {
		return out, err
	}
	if assignErr != nil {
		return out, assignErr
	}
	// A cancellation that arrives after the last host was assigned leaves
	// assignErr nil. Report it so the caller does not treat the run as
	// complete and write output.
	return out, ctx.Err()
}
