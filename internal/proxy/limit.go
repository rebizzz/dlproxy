package proxy

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	limiterIdleTimeout = 10 * time.Minute
	limiterSweepEvery  = 256
)

func limitKey(ip netip.Addr) netip.Prefix {
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	return netip.PrefixFrom(ip, 64).Masked()
}

type concurrencyLimiter struct {
	perIPLimit int
	global     chan struct{}
	mu         sync.Mutex
	perIP      map[netip.Prefix]int
}

func newConcurrencyLimiter(perIP, global int) *concurrencyLimiter {
	l := &concurrencyLimiter{
		perIPLimit: perIP,
		perIP:      make(map[netip.Prefix]int),
	}
	if global > 0 {
		l.global = make(chan struct{}, global)
	}
	return l
}

func (l *concurrencyLimiter) acquire(ip netip.Addr) (func(), bool) {
	if l == nil {
		return func() {}, true
	}
	if l.global != nil {
		select {
		case l.global <- struct{}{}:
		default:
			return nil, false
		}
	}
	releaseGlobal := func() {
		if l.global != nil {
			<-l.global
		}
	}
	if l.perIPLimit <= 0 {
		return releaseGlobal, true
	}

	key := limitKey(ip)
	l.mu.Lock()
	if l.perIP[key] >= l.perIPLimit {
		l.mu.Unlock()
		releaseGlobal()
		return nil, false
	}
	l.perIP[key]++
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			if l.perIP[key] <= 1 {
				delete(l.perIP, key)
			} else {
				l.perIP[key]--
			}
			l.mu.Unlock()
			releaseGlobal()
		})
	}, true
}

type rateEntry struct {
	lim  *rate.Limiter
	last atomic.Int64
}

func (e *rateEntry) wait(ctx context.Context, n int) error {
	if e == nil || n <= 0 {
		return nil
	}
	return e.lim.WaitN(ctx, n)
}

func (e *rateEntry) touchAt(t time.Time) {
	if e != nil {
		e.last.Store(t.UnixNano())
	}
}

type bandwidthLimiter struct {
	rate    rate.Limit
	burst   int
	mu      sync.Mutex
	entries map[netip.Prefix]*rateEntry
	gets    int
}

func newBandwidthLimiter(bytesPerSec int64) *bandwidthLimiter {
	if bytesPerSec <= 0 {
		return nil
	}
	burst := int64(64 << 10)
	if bytesPerSec < burst {
		burst = bytesPerSec
	}
	return &bandwidthLimiter{
		rate:    rate.Limit(bytesPerSec),
		burst:   int(burst),
		entries: make(map[netip.Prefix]*rateEntry),
	}
}

func (l *bandwidthLimiter) get(ip netip.Addr) *rateEntry {
	if l == nil {
		return nil
	}
	key := limitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()

	l.gets++
	if l.gets%limiterSweepEvery == 0 {
		l.sweepLocked(time.Now())
	}
	if entry, ok := l.entries[key]; ok {
		return entry
	}
	entry := &rateEntry{lim: rate.NewLimiter(l.rate, l.burst)}
	entry.touchAt(time.Now())
	l.entries[key] = entry
	return entry
}

func (l *bandwidthLimiter) sweep(now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)
}

func (l *bandwidthLimiter) sweepLocked(now time.Time) {
	cutoff := now.Add(-limiterIdleTimeout).UnixNano()
	for key, entry := range l.entries {
		if entry.last.Load() < cutoff {
			delete(l.entries, key)
		}
	}
}

func (l *bandwidthLimiter) size() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func bufferSize(bytesPerSec int64) int {
	const maxBuffer = 32 << 10
	if bytesPerSec <= 0 || bytesPerSec >= maxBuffer {
		return maxBuffer
	}
	return int(bytesPerSec)
}
