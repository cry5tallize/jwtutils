package jwtutils_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	j "github.com/cry5tallize/jwtutils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestIssueContract(t *testing.T) {
	_, err := j.NewIssuer[user]("")
	require.ErrorIs(t, err, j.ErrEmptySecret)
	_, err = j.NewIssuer[user](key, j.WithTTL(time.Millisecond))
	require.ErrorIs(t, err, j.ErrInvalidTTL)
	_, err = j.NewIssuer[user](key, j.WithJTIGenerator(nil))
	require.ErrorIs(t, err, j.ErrMissingTokenID)
	var missing *j.Claims[user]
	require.ErrorIs(t, missing.ValidateExpected("", "", ""), j.ErrInvalidToken)
	require.False(t, missing.HasAudience("api"))

	now := time.Unix(1800000000, 0)
	i, err := j.NewIssuer[user](key, j.WithTTL(time.Minute), j.WithNowFunc(func() time.Time { return now }),
		j.WithSubject("access"), j.WithIssuer("shop"), j.WithAudience("api"))
	require.NoError(t, err)
	for _, tc := range []struct {
		req  j.IssueTokenRequest[user]
		want error
	}{
		{j.IssueTokenRequest[user]{TTL: -1}, j.ErrInvalidTTL},
		{j.IssueTokenRequest[user]{Subject: "refresh"}, j.ErrInvalidTokenSubject},
		{j.IssueTokenRequest[user]{Issuer: "other"}, j.ErrInvalidTokenIssuer},
		{j.IssueTokenRequest[user]{Audience: "other"}, j.ErrInvalidTokenAudience},
	} {
		raw, c, err := i.Issue(tc.req)
		require.ErrorIs(t, err, tc.want)
		require.Empty(t, raw)
		require.Nil(t, c)
	}
	raw, c, err := i.Issue(j.IssueTokenRequest[user]{Data: user{UserID: 42}})
	require.NoError(t, err)
	require.Len(t, c.ID, 32)
	require.Equal(t, now.Add(time.Minute), c.ExpiresAt.Time)
	short, _, err := i.Issue(j.IssueTokenRequest[user]{TTL: time.Second})
	require.NoError(t, err)
	now = now.Add(time.Second)
	_, err = i.ParseAndValidate(short)
	require.ErrorIs(t, err, jwt.ErrTokenExpired)
	got, err := i.ParseAndValidate(raw)
	require.NoError(t, err)
	require.Equal(t, c.Data, got.Data)
	require.True(t, got.HasAudience("api"))
	bad, err := j.NewIssuer[chan int](key)
	require.NoError(t, err)
	_, _, err = bad.Issue(j.IssueTokenRequest[chan int]{})
	require.Error(t, err)
}

type failedStore struct{ err error }

func (s failedStore) Revoke(context.Context, string, time.Time) error { return s.err }
func (s failedStore) IsRevoked(context.Context, string) (bool, error) {
	return false, s.err
}

func TestStoreUnavailable(t *testing.T) {
	ctx := context.Background()
	fail := errors.New("offline")
	i, err := j.NewIssuer[user](key, j.WithBlacklist(failedStore{fail}))
	require.NoError(t, err)
	raw, _, err := i.Issue(j.IssueTokenRequest[user]{})
	require.NoError(t, err)
	require.ErrorIs(t, i.Revoke(ctx, "invalid"), j.ErrInvalidToken)
	require.ErrorIs(t, i.Revoke(ctx, raw), fail)
	c, err := i.Validate(ctx, raw)
	require.ErrorIs(t, err, fail)
	require.Nil(t, c)
}

func TestSessionRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	clock := func() time.Time { return now }
	open := func() (*j.FileBlacklist, *j.Issuer[user]) {
		b, err := j.NewFileBlacklist(dir, j.WithFileBlacklistLogFilename("events"),
			j.WithFileBlacklistSnapshotFilename("state"), j.WithFileBlacklistNowFunc(clock),
			j.WithFileBlacklistSyncOnWrite(true), j.WithFileBlacklistSnapshotInterval(0))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, b.Close()) })
		i, err := j.NewIssuer[user](key, j.WithNowFunc(clock), j.WithBlacklist(b))
		require.NoError(t, err)
		return b, i
	}
	b, i := open()
	req := j.IssueTokenRequest[user]{Data: user{UserID: 1}}
	first, c, err := i.Issue(req)
	require.NoError(t, err)
	second, _, err := i.Issue(req)
	require.NoError(t, err)
	require.NoError(t, i.Revoke(ctx, first))
	require.NoError(t, i.Revoke(ctx, first))
	require.NoError(t, b.Close())
	require.ErrorIs(t, b.Snapshot(), j.ErrFileBlacklistClosed)
	require.ErrorIs(t, b.Revoke(ctx, c.ID, c.ExpiresAt.Time), j.ErrFileBlacklistClosed)
	b, i = open()
	_, err = i.Validate(ctx, first)
	require.ErrorIs(t, err, j.ErrTokenRevoked)
	_, err = i.Validate(ctx, second)
	require.NoError(t, err)
	now = c.ExpiresAt.Time
	found, err := b.IsRevoked(ctx, c.ID)
	require.NoError(t, err)
	require.False(t, found)
	require.NoError(t, b.Snapshot())
	data, err := os.ReadFile(filepath.Join(dir, "state"))
	require.NoError(t, err)
	require.JSONEq(t, "[]", string(data))
}

func TestReplayAfterInterruptedShutdown(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	for file, data := range map[string]string{
		"jwt_blacklist.snapshot": `[{"token_id":"old","expire_at":1},{"token_id":"saved","expire_at":0}]`,
		"jwt_blacklist.log": "\n" + `{"token_id":"past","expire_at":2}
{"token_id":"new","expire_at":4102444800000}`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(data), 0600))
	}
	b, err := j.NewFileBlacklist(dir)
	require.NoError(t, err)
	defer b.Close()
	require.ErrorIs(t, b.Revoke(ctx, "", time.Time{}), j.ErrMissingTokenID)
	_, err = b.IsRevoked(ctx, "")
	require.ErrorIs(t, err, j.ErrMissingTokenID)
	require.NoError(t, b.Revoke(ctx, "late", time.Unix(1, 0)))
	for id, want := range map[string]bool{"old": false, "past": false, "late": false, "saved": true, "new": true} {
		got, err := b.IsRevoked(ctx, id)
		require.NoError(t, err)
		require.Equal(t, want, got, id)
	}
}

func TestStorageErrors(t *testing.T) {
	_, err := j.NewFileBlacklist("")
	require.Error(t, err)
	for _, name := range []string{"jwt_blacklist.snapshot", "jwt_blacklist.log"} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte("{"), 0600))
		_, err := j.NewFileBlacklist(dir)
		require.Error(t, err)
		_, err = j.NewFileBlacklist(path)
		require.Error(t, err)
	}
	dir := t.TempDir()
	b, err := j.NewFileBlacklist(dir, j.WithFileBlacklistSnapshotInterval(0))
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(dir, "jwt_blacklist.snapshot.tmp"), 0700))
	require.Error(t, b.Snapshot())
	require.Error(t, b.Close())
}

func TestConcurrentSnapshotRecovery(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	b, err := j.NewFileBlacklist(dir, j.WithFileBlacklistSnapshotInterval(time.Millisecond))
	require.NoError(t, err)
	defer b.Close()
	var wg sync.WaitGroup
	for n := 0; n < 32; n++ {
		id := fmt.Sprint(n)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := b.Revoke(ctx, id, time.Time{}); err != nil {
				t.Error(err)
			}
			if ok, err := b.IsRevoked(ctx, id); !ok || err != nil {
				t.Errorf("revocation %s: %v, %v", id, ok, err)
			}
		}()
	}
	require.NoError(t, b.Snapshot())
	wg.Wait()
	require.NoError(t, b.Close())
	restored, err := j.NewFileBlacklist(dir)
	require.NoError(t, err)
	defer restored.Close()
	for n := 0; n < 32; n++ {
		ok, err := restored.IsRevoked(ctx, fmt.Sprint(n))
		require.NoError(t, err)
		require.True(t, ok)
	}
}
