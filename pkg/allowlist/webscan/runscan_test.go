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
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func manyHosts(n int) []string {
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("h%03d.example", i)
	}
	return hosts
}

func TestRunScanStopsAssigningOnPersistError(t *testing.T) {
	t.Parallel()
	hosts := manyHosts(400)
	diskErr := errors.New("no space left on device")
	var scanned atomic.Int32
	scan := func(host string) HostResult {
		scanned.Add(1)
		return HostResult{Host: host, Kind: KindDialFail}
	}
	var calls atomic.Int32
	persist := func([]HostResult) error {
		calls.Add(1)
		return diskErr
	}
	results, err := RunScan(context.Background(), hosts, 2, scan, persist, 1)
	if !errors.Is(err, diskErr) {
		t.Fatalf("err=%v, want %v", err, diskErr)
	}
	if calls.Load() != 1 {
		t.Fatalf("persist called %d times, want 1", calls.Load())
	}
	// Two workers can be in flight when the failure is recorded, so allow a
	// small margin, but the scan must not run to the end of the list.
	if got := int(scanned.Load()); got >= len(hosts) {
		t.Fatalf("scanned %d of %d hosts after a persistence failure", got, len(hosts))
	}
	if len(results) != int(scanned.Load()) {
		t.Fatalf("returned %d results, scanned %d", len(results), scanned.Load())
	}
}

func TestRunScanReportsLateCancellation(t *testing.T) {
	t.Parallel()
	hosts := manyHosts(4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var done atomic.Int32
	scan := func(host string) HostResult {
		// Cancel only once every host has been assigned and is running, so
		// the assignment loop never sees ctx.Done().
		if int(done.Add(1)) == len(hosts) {
			cancel()
		}
		for ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		return HostResult{Host: host, Kind: KindDialFail}
	}
	results, err := RunScan(ctx, hosts, len(hosts), scan, nil, 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
	if len(results) != len(hosts) {
		t.Fatalf("got %d results, want %d", len(results), len(hosts))
	}
}

func TestNewPacerUnlimited(t *testing.T) {
	t.Parallel()
	pace, err := NewPacer(0)
	if err != nil || pace != nil {
		t.Fatalf("NewPacer(0) = %v, %v; want nil, nil (unlimited)", pace != nil, err)
	}
}

func TestValidateRate(t *testing.T) {
	t.Parallel()
	for _, rate := range []float64{0, 0.5, 1, 10, 1000, 1e9} {
		if err := ValidateRate(rate); err != nil {
			t.Errorf("ValidateRate(%v) = %v, want nil", rate, err)
		}
	}
	for _, rate := range []float64{-1, -0.001, math.NaN(), math.Inf(1), math.Inf(-1), 1e-12, 1e10} {
		if err := ValidateRate(rate); err == nil {
			t.Errorf("ValidateRate(%v) = nil, want an error", rate)
		}
		if p, err := NewPacer(rate); err == nil || p != nil {
			t.Errorf("NewPacer(%v) = %v, %v; want an error and no pacer", rate, p != nil, err)
		}
	}
}

func mustPacer(t *testing.T, rate float64) Pacer {
	t.Helper()
	p, err := NewPacer(rate)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunScanPacedSpacesStarts(t *testing.T) {
	t.Parallel()
	hosts := manyHosts(6)
	var (
		mu     sync.Mutex
		starts []time.Time
	)
	scan := func(host string) HostResult {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		return HostResult{Host: host, Kind: KindDialFail}
	}
	// 50/s is 20ms apart. Six hosts need at least five gaps (100ms).
	begin := time.Now()
	results, err := RunScanPaced(context.Background(), hosts, 4, mustPacer(t, 50), scan, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(hosts) {
		t.Fatalf("got %d results, want %d", len(results), len(hosts))
	}
	if elapsed := time.Since(begin); elapsed < 90*time.Millisecond {
		t.Fatalf("six hosts at 50/s finished in %s, want at least 100ms", elapsed)
	}
}

// TestRunScanPacedSaturatedWorkers keeps every worker busy for longer than
// the pacing interval. Starts must still be spaced by the interval, not
// released together when workers free up.
func TestRunScanPacedSaturatedWorkers(t *testing.T) {
	t.Parallel()
	hosts := manyHosts(8)
	var (
		mu     sync.Mutex
		starts []time.Time
	)
	scan := func(host string) HostResult {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		time.Sleep(300 * time.Millisecond) // three intervals at 10/s
		return HostResult{Host: host, Kind: KindDialFail}
	}
	if _, err := RunScanPaced(context.Background(), hosts, 2, mustPacer(t, 10), scan, nil, 10); err != nil {
		t.Fatal(err)
	}
	if len(starts) != len(hosts) {
		t.Fatalf("started %d hosts, want %d", len(starts), len(hosts))
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < 80*time.Millisecond {
			t.Errorf("start %d followed start %d by %s, want at least about 100ms", i, i-1, gap)
		}
	}
}

func TestRunScanPacedStopsOnCancel(t *testing.T) {
	t.Parallel()
	hosts := manyHosts(50)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var scanned atomic.Int32
	scan := func(host string) HostResult {
		if scanned.Add(1) == 2 {
			cancel()
		}
		return HostResult{Host: host, Kind: KindDialFail}
	}
	// One start per second: a cancelled run must not wait out the pacer.
	begin := time.Now()
	results, err := RunScanPaced(ctx, hosts, 2, mustPacer(t, 1), scan, nil, 1)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
	if elapsed := time.Since(begin); elapsed > 5*time.Second {
		t.Fatalf("cancel took %s", elapsed)
	}
	if len(results) >= len(hosts) {
		t.Fatalf("scanned all %d hosts despite cancel", len(results))
	}
}
