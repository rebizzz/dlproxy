package server

import (
	"sync"
	"time"
)

type Lease interface {
	Commit()
	Release()
}

type DownloadRequest struct {
	ID        string
	Max       int
	ExpiresAt time.Time
	Now       time.Time
	Range     bool
}

type UsageStore interface {
	Reserve(DownloadRequest) (Lease, bool)
}

type noopLease struct{}

func (noopLease) Commit()  {}
func (noopLease) Release() {}

type usageEntry struct {
	committed    int
	pending      int
	expiresAt    time.Time
	sessionUntil time.Time
}

type usageSnapshot struct {
	Committed    int       `json:"committed"`
	ExpiresAt    time.Time `json:"expires_at"`
	SessionUntil time.Time `json:"session_until"`
}

type MemoryUsageStore struct {
	mu         sync.Mutex
	entries    map[string]*usageEntry
	sessionTTL time.Duration
	onChange   func(map[string]usageSnapshot)
}

func NewMemoryUsageStore(sessionTTL time.Duration) *MemoryUsageStore {
	if sessionTTL <= 0 {
		sessionTTL = 10 * time.Minute
	}
	return &MemoryUsageStore{
		entries:    make(map[string]*usageEntry),
		sessionTTL: sessionTTL,
	}
}

func (m *MemoryUsageStore) Reserve(req DownloadRequest) (Lease, bool) {
	if req.Max <= 0 || req.ID == "" {
		return noopLease{}, true
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.entries) > 1024 {
		m.pruneLocked(req.Now)
	}
	entry, ok := m.entries[req.ID]
	if !ok {
		entry = &usageEntry{}
		m.entries[req.ID] = entry
	}

	if req.Range && (entry.pending > 0 || req.Now.Before(entry.sessionUntil)) {
		return noopLease{}, true
	}
	if entry.committed+entry.pending >= req.Max {
		return nil, false
	}

	entry.pending++
	if req.ExpiresAt.After(entry.expiresAt) {
		entry.expiresAt = req.ExpiresAt
	}
	return &memoryLease{store: m, id: req.ID, now: req.Now}, true
}

func (m *MemoryUsageStore) pruneLocked(now time.Time) {
	for id, entry := range m.entries {
		if entry.pending == 0 && now.After(entry.expiresAt) {
			delete(m.entries, id)
		}
	}
}

func (m *MemoryUsageStore) snapshotLocked() map[string]usageSnapshot {
	out := make(map[string]usageSnapshot, len(m.entries))
	for id, entry := range m.entries {
		if entry.committed == 0 {
			continue
		}
		out[id] = usageSnapshot{
			Committed:    entry.committed,
			ExpiresAt:    entry.expiresAt,
			SessionUntil: entry.sessionUntil,
		}
	}
	return out
}

func (m *MemoryUsageStore) notifyLocked() {
	if m.onChange != nil {
		m.onChange(m.snapshotLocked())
	}
}

type memoryLease struct {
	store *MemoryUsageStore
	id    string
	now   time.Time
	once  sync.Once
}

func (l *memoryLease) Commit() {
	l.once.Do(func() {
		l.store.mu.Lock()
		defer l.store.mu.Unlock()
		entry, ok := l.store.entries[l.id]
		if !ok {
			return
		}
		if entry.pending > 0 {
			entry.pending--
		}
		entry.committed++
		entry.sessionUntil = l.now.Add(l.store.sessionTTL)
		l.store.notifyLocked()
	})
}

func (l *memoryLease) Release() {
	l.once.Do(func() {
		l.store.mu.Lock()
		defer l.store.mu.Unlock()
		entry, ok := l.store.entries[l.id]
		if !ok {
			return
		}
		if entry.pending > 0 {
			entry.pending--
		}
		if entry.committed == 0 && entry.pending == 0 {
			delete(l.store.entries, l.id)
		}
	})
}
