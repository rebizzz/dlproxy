package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// NewFileUsageStore returns a usage store that mirrors committed downloads to
// path after every mutation, so max_downloads survives a restart. The file is
// replaced atomically and only records token IDs, never token contents.
func NewFileUsageStore(path string, sessionTTL time.Duration, logger *slog.Logger) (*MemoryUsageStore, error) {
	if path == "" {
		return nil, errors.New("usage file path is empty")
	}

	store := NewMemoryUsageStore(sessionTTL)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(data) > 0 {
		var snapshot map[string]usageSnapshot
		if err := json.Unmarshal(data, &snapshot); err != nil {
			return nil, fmt.Errorf("parse usage file %s: %w", path, err)
		}
		now := time.Now()
		for id, record := range snapshot {
			if record.Committed <= 0 || !now.Before(record.ExpiresAt) {
				continue
			}
			store.entries[id] = &usageEntry{
				committed:    record.Committed,
				expiresAt:    record.ExpiresAt,
				sessionUntil: record.SessionUntil,
			}
		}
	}

	writer := &fileUsageWriter{path: path}
	if err := writer.save(store.snapshotLocked()); err != nil {
		return nil, fmt.Errorf("initialize usage file %s: %w", path, err)
	}
	store.onChange = func(snapshot map[string]usageSnapshot) {
		if err := writer.save(snapshot); err != nil && logger != nil {
			logger.Warn("persist usage state", "path", path, "error", err)
		}
	}
	return store, nil
}

type fileUsageWriter struct {
	path string
}

func (w *fileUsageWriter) save(snapshot map[string]usageSnapshot) error {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}

	dir := filepath.Dir(w.path)
	tmp, err := os.CreateTemp(dir, ".usage-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, w.path); err != nil {
		return err
	}
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}
