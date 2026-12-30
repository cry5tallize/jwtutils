package jwtutils

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type faultLog struct {
	blacklistLog
	syncFn func() error
	cutErr error
}

func (f *faultLog) Sync() error { return f.syncFn() }
func (f *faultLog) Truncate(size int64) error {
	if f.cutErr != nil {
		return f.cutErr
	}
	return f.blacklistLog.Truncate(size)
}

func TestSlowSyncDoesNotBlockLookup(t *testing.T) {
	ctx := context.Background()
	b, err := NewFileBlacklist(t.TempDir(), WithFileBlacklistSnapshotInterval(0), WithFileBlacklistSyncOnWrite(true))
	require.NoError(t, err)
	defer b.Close()
	start, resume := make(chan struct{}), make(chan struct{})
	fail := errors.New("sync failed")
	b.logFile = &faultLog{blacklistLog: b.logFile, syncFn: func() error {
		close(start)
		<-resume
		return fail
	}}
	done := make(chan error, 1)
	go func() { done <- b.Revoke(ctx, "slow", time.Time{}) }()
	select {
	case <-start:
	case <-time.After(time.Second):
		close(resume)
		t.Fatal("Sync not reached")
	}
	result := make(chan bool, 1)
	go func() {
		ok, err := b.IsRevoked(ctx, "slow")
		result <- ok && err == nil
	}()
	select {
	case ok := <-result:
		close(resume)
		require.True(t, ok)
	case <-time.After(time.Second):
		close(resume)
		t.Fatal("lookup blocked on disk")
	}
	require.ErrorIs(t, <-done, fail)
}

type partialLog struct{ blacklistLog }

type blockedWriter struct {
	started chan struct{}
	resume  chan struct{}
}

func (w blockedWriter) Write(p []byte) (int, error) {
	close(w.started)
	<-w.resume
	return 0, os.ErrInvalid
}

func TestSlowSnapshotDoesNotBlockLookup(t *testing.T) {
	ctx := context.Background()
	b, err := NewFileBlacklist(t.TempDir(), WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	defer b.Close()
	require.NoError(t, b.Revoke(ctx, "id", time.Time{}))
	w := blockedWriter{make(chan struct{}), make(chan struct{})}
	defer close(w.resume)
	done := make(chan error, 1)
	go func() {
		b.writeMu.Lock()
		defer b.writeMu.Unlock()
		done <- b.writeSnapshot(w)
	}()
	select {
	case <-w.started:
	case <-time.After(time.Second):
		t.Fatal("snapshot writer not reached")
	}
	require.True(t, b.mu.TryRLock())
	b.mu.RUnlock()
	ok, err := b.IsRevoked(ctx, "id")
	require.NoError(t, err)
	require.True(t, ok)
	w.resume <- struct{}{}
	require.ErrorIs(t, <-done, os.ErrInvalid)
}

func TestDirectoryRecoveryAfterFailedOpen(t *testing.T) {
	dir := t.TempDir()
	_, err := NewFileBlacklist(dir, WithFileBlacklistLogFilename(defaultBlacklistSnapshotFilename))
	require.Error(t, err)
	path := filepath.Join(dir, defaultBlacklistSnapshotFilename)
	for _, content := range []string{"[", "[{", "{}"} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		_, err := NewFileBlacklist(dir)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrFileBlacklistLocked)
	}
	require.NoError(t, os.WriteFile(path, nil, 0600))
	b, err := NewFileBlacklist(dir)
	require.NoError(t, err)
	require.NoError(t, b.Close())
}

func (p partialLog) Write(data []byte) (int, error) {
	n, _ := p.blacklistLog.Write(data[:1])
	return n, os.ErrInvalid
}

func TestPartialWriteRequiresSnapshot(t *testing.T) {
	b, err := NewFileBlacklist(t.TempDir(), WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	defer b.Close()
	ctx := context.Background()
	original := b.logFile
	b.logFile = partialLog{original}
	require.ErrorIs(t, b.Revoke(ctx, "one", time.Time{}), os.ErrInvalid)
	b.logFile = original
	require.ErrorIs(t, b.Revoke(ctx, "two", time.Time{}), os.ErrInvalid)
	require.NoError(t, b.Snapshot())
	require.NoError(t, b.Revoke(ctx, "two", time.Time{}))
}

func TestSnapshotFailureAndRecovery(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	b, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	defer b.Close()
	_, err = NewFileBlacklist(dir)
	require.ErrorIs(t, err, ErrFileBlacklistLocked)
	require.NoError(t, b.Revoke(ctx, "a", time.Time{}))
	f := &faultLog{blacklistLog: b.logFile, cutErr: errors.New("cannot truncate")}
	b.logFile = f
	require.ErrorIs(t, b.Snapshot(), f.cutErr)
	require.NoError(t, b.Revoke(ctx, "b", time.Time{}))
	s := b.Stats()
	require.Equal(t, 2, s.Entries)
	require.Positive(t, s.LogSize)
	require.ErrorIs(t, s.LastSnapshotError, f.cutErr)
	f.cutErr = nil
	require.NoError(t, b.Snapshot())
	s = b.Stats()
	require.Zero(t, s.LogSize)
	require.Equal(t, uint64(1), s.SnapshotErrors)
	require.Equal(t, uint64(1), s.SnapshotCount)
	require.NoError(t, b.Close())
	next, err := NewFileBlacklist(dir)
	require.NoError(t, err)
	defer next.Close()
	for _, id := range []string{"a", "b"} {
		ok, err := next.IsRevoked(ctx, id)
		require.NoError(t, err)
		require.True(t, ok)
	}
}

func TestPeriodicFailureNotification(t *testing.T) {
	dir := t.TempDir()
	ch := make(chan error, 1)
	b, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(10*time.Millisecond),
		WithFileBlacklistErrorHandler(func(err error) {
			select {
			case ch <- err:
			default:
			}
		}))
	require.NoError(t, err)
	defer b.Close()
	// 用同名目录阻止临时文件替换目标。
	blocked := filepath.Join(dir, "blocked")
	require.NoError(t, os.Mkdir(blocked, 0700))
	b.writeMu.Lock()
	original := b.snapshotPath
	b.snapshotPath = blocked
	b.writeMu.Unlock()
	select {
	case err := <-ch:
		require.ErrorContains(t, err, "rename snapshot")
	case <-time.After(3 * time.Second):
		t.Fatal("missing background error")
	}
	require.Positive(t, b.Stats().SnapshotErrors)
	b.writeMu.Lock()
	b.snapshotPath = original
	b.writeMu.Unlock()
	require.NoError(t, b.Close())
}

func TestLogBoundary(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, defaultBlacklistLogFilename)
	require.NoError(t, os.WriteFile(log, []byte(`{"token_id":"old","expire_at":0}`), 0600))
	b, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	defer b.Close()
	long := strings.Repeat("x", 70000)
	require.NoError(t, b.Revoke(context.Background(), long, time.Time{}))
	copyDir := t.TempDir()
	data, err := os.ReadFile(log)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(copyDir, defaultBlacklistLogFilename), data, 0600))
	next, err := NewFileBlacklist(copyDir)
	require.NoError(t, err)
	defer next.Close()
	require.Equal(t, 2, next.Stats().Entries)
}

func TestCloseUnderLoad(t *testing.T) {
	b, err := NewFileBlacklist(t.TempDir())
	require.NoError(t, err)
	ctx := context.Background()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for n := 0; n < 32; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			var err error
			switch n % 4 {
			case 0:
				err = b.Close()
			case 1:
				err = b.Snapshot()
			case 2:
				err = b.Revoke(ctx, fmt.Sprint(n), time.Time{})
			case 3:
				_, err = b.IsRevoked(ctx, "2")
			}
			if err != nil && !errors.Is(err, ErrFileBlacklistClosed) {
				t.Error(err)
			}
		}(n)
	}
	close(start)
	wg.Wait()
	require.NoError(t, b.Close())
}

func TestBlacklistModel(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	ctx := context.Background()
	open := func() *FileBlacklist {
		b, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(0),
			WithFileBlacklistNowFunc(func() time.Time { return now }))
		require.NoError(t, err)
		return b
	}
	b := open()
	defer func() { b.Close() }()
	model := map[string]time.Time{}
	rng := rand.New(rand.NewSource(42))
	for n := 0; n < 300; n++ {
		id := fmt.Sprint(rng.Intn(12))
		switch rng.Intn(15) {
		case 0:
			require.NoError(t, b.Close())
			b = open()
		case 1:
			require.NoError(t, b.Snapshot())
		case 2, 3:
			now = now.Add(time.Second)
		default:
			exp := now.Add(time.Duration(rng.Intn(6)-1) * time.Second)
			if rng.Intn(5) == 0 {
				exp = time.Time{}
			}
			require.NoError(t, b.Revoke(ctx, id, exp))
			if exp.IsZero() || exp.After(now) {
				model[id] = exp
			}
		}
		for id, exp := range model {
			ok, err := b.IsRevoked(ctx, id)
			require.NoError(t, err)
			require.Equal(t, exp.IsZero() || exp.After(now), ok, "step %d id %s", n, id)
		}
	}
}

func FuzzBlacklistRecovery(f *testing.F) {
	f.Add([]byte(`{"token_id":"id","expire_at":0}`), false)
	f.Add([]byte(`[{"token_id":"id","expire_at":0}]`), true)
	f.Add([]byte(`{"token_id":`), false)
	f.Fuzz(func(t *testing.T, data []byte, snapshot bool) {
		dir := t.TempDir()
		name := defaultBlacklistLogFilename
		if snapshot {
			name = defaultBlacklistSnapshotFilename
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
		opts := []FileBlacklistOption{WithFileBlacklistSnapshotInterval(0),
			WithFileBlacklistNowFunc(func() time.Time { return time.Unix(1800000000, 0) })}
		b, err := NewFileBlacklist(dir, opts...)
		if err != nil {
			return
		}
		require.NoError(t, b.Close())
		next, err := NewFileBlacklist(dir, opts...)
		require.NoError(t, err)
		defer next.Close()
		require.Equal(t, b.items, next.items)
	})
}
