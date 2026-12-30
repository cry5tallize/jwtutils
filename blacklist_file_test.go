package jwtutils

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLogWriteFailure(t *testing.T) {
	b, err := NewFileBlacklist(t.TempDir(), WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	require.NoError(t, b.logFile.Close())
	require.ErrorIs(t, b.Revoke(context.Background(), "session", time.Time{}), os.ErrClosed)
	require.ErrorIs(t, b.Close(), os.ErrClosed)
}

func TestPeriodicSnapshot(t *testing.T) {
	dir := t.TempDir()
	b, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(10*time.Millisecond))
	require.NoError(t, err)
	defer b.Close()
	require.NoError(t, b.Revoke(context.Background(), "session", time.Time{}))
	require.Eventually(t, func() bool {
		b.mu.RLock()
		defer b.mu.RUnlock()
		info, err := os.Stat(filepath.Join(dir, defaultBlacklistLogFilename))
		return err == nil && info.Size() == 0
	}, 3*time.Second, 5*time.Millisecond)
}

func TestFileBlacklistCloseIsIdempotent(t *testing.T) {
	b, err := NewFileBlacklist(t.TempDir(), WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)

	require.NoError(t, b.Close())
	require.NotPanics(t, func() {
		require.NoError(t, b.Close())
	})
}

func TestFileBlacklistSnapshotPersistsRevocation(t *testing.T) {
	dir := t.TempDir()
	b, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)

	require.NoError(t, b.Revoke(context.Background(), "token-1", time.Now().Add(time.Hour)))
	require.NoError(t, b.Snapshot())
	require.NoError(t, b.Close())

	restored, err := NewFileBlacklist(dir, WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	defer restored.Close()

	revoked, err := restored.IsRevoked(context.Background(), "token-1")
	require.NoError(t, err)
	require.True(t, revoked)
}
