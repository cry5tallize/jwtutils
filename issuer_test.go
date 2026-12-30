package jwtutils_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	j "github.com/cry5tallize/jwtutils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

const key = "0123456789abcdef0123456789abcdef"

type user struct {
	UserID int64 `json:"user_id"`
}

func ExampleIssuer_Validate() {
	i, err := j.NewIssuer[user](key, j.WithIssuer("shop"))
	if err != nil {
		panic(err)
	}
	token, _, err := i.Issue(j.IssueTokenRequest[user]{Data: user{UserID: 42}})
	if err != nil {
		panic(err)
	}
	c, err := i.Validate(context.Background(), token)
	if err != nil {
		panic(err)
	}
	fmt.Println(c.Data.UserID, c.Issuer)
	// Output: 42 shop
}

func TestPolicy(t *testing.T) {
	now := time.Unix(1800000000, 0)
	clock := j.WithNowFunc(func() time.Time { return now })
	i, err := j.NewIssuer[user](key, clock, j.WithSubject("access"), j.WithIssuer("shop"), j.WithAudience("api"))
	require.NoError(t, err)
	s, c, err := i.Issue(j.IssueTokenRequest[user]{Data: user{UserID: 1}})
	require.NoError(t, err)
	require.Equal(t, now.Add(2*time.Hour), c.ExpiresAt.Time)
	require.ErrorIs(t, i.Revoke(context.Background(), s), j.ErrNoBlacklist)
	for _, test := range []struct {
		opt  j.Option
		want error
	}{
		{j.WithIssuer("other"), j.ErrInvalidTokenIssuer},
		{j.WithAudience("other"), j.ErrInvalidTokenAudience},
		{j.WithSubject("other"), j.ErrInvalidTokenSubject},
	} {
		other, err := j.NewIssuer[user](key, clock, test.opt)
		require.NoError(t, err)
		_, err = other.ParseAndValidate(s)
		require.ErrorIs(t, err, test.want)
	}
	check := func(raw string, want error) {
		t.Helper()
		_, err := i.ParseAndValidate(raw)
		require.ErrorIs(t, err, want)
	}
	sign := func(method jwt.SigningMethod, secret string) string {
		raw, err := jwt.NewWithClaims(method, c).SignedString([]byte(secret))
		require.NoError(t, err)
		return raw
	}
	check("", j.ErrEmptyToken)
	check(sign(jwt.SigningMethodHS384, key), j.ErrInvalidSigningMethod)
	check(sign(jwt.SigningMethodHS256, key+"x"), jwt.ErrTokenSignatureInvalid)
	c.ExpiresAt = nil
	check(sign(jwt.SigningMethodHS256, key), jwt.ErrTokenRequiredClaimMissing)
	c.ExpiresAt = jwt.NewNumericDate(now.Add(time.Hour))
	c.ID = ""
	check(sign(jwt.SigningMethodHS256, key), j.ErrMissingTokenID)
	now = now.Add(-time.Second)
	check(s, jwt.ErrTokenNotValidYet)
	now = now.Add(2*time.Hour + time.Second)
	check(s, jwt.ErrTokenExpired)
}

func TestRevocation(t *testing.T) {
	ctx := context.Background()
	b, err := j.NewFileBlacklist(t.TempDir())
	require.NoError(t, err)
	defer b.Close()
	i, err := j.NewIssuer[user](key, j.WithBlacklist(b))
	require.NoError(t, err)
	s, _, err := i.Issue(j.IssueTokenRequest[user]{Data: user{UserID: 1}})
	require.NoError(t, err)
	require.NoError(t, i.Revoke(ctx, s))
	_, err = i.ParseAndValidate(s)
	require.ErrorIs(t, err, j.ErrTokenRevoked)

	other, err := j.NewIssuer[string](key, j.WithBlacklist(b))
	require.NoError(t, err)
	raw, _, err := other.Issue(j.IssueTokenRequest[string]{Data: "tenant"})
	require.NoError(t, err)
	got, err := other.Validate(ctx, raw)
	require.NoError(t, err)
	require.Equal(t, "tenant", got.Data)
	_, err = i.Validate(ctx, raw)
	require.ErrorIs(t, err, j.ErrInvalidToken)
	require.NoError(t, other.Revoke(ctx, raw))
	_, err = other.Validate(ctx, raw)
	require.ErrorIs(t, err, j.ErrTokenRevoked)
	require.NoError(t, b.Close())
	_, err = i.Validate(ctx, s)
	require.True(t, errors.Is(err, j.ErrFileBlacklistClosed))
}

func TestConcurrent(t *testing.T) {
	i, err := j.NewIssuer[user](key)
	require.NoError(t, err)
	for n := 0; n < 16; n++ {
		t.Run("roundtrip", func(t *testing.T) {
			t.Parallel()
			s, c, err := i.Issue(j.IssueTokenRequest[user]{Data: user{UserID: 1}})
			require.NoError(t, err)
			got, err := i.ParseAndValidate(s)
			require.NoError(t, err)
			require.Equal(t, c.ID, got.ID)
		})
	}
}

func TestJTIGenerator(t *testing.T) {
	b, err := j.NewFileBlacklist(t.TempDir())
	require.NoError(t, err)
	defer b.Close()
	fail := errors.New("generator offline")
	n := 0
	i, err := j.NewIssuer[string](key, j.WithBlacklist(b), j.WithJTIGenerator(func() (string, error) {
		n++
		switch n {
		case 1, 2:
			return fmt.Sprintf("session-%d", n), nil
		case 3:
			return "", nil
		default:
			return "", fail
		}
	}))
	require.NoError(t, err)
	req := j.IssueTokenRequest[string]{Data: "tenant"}
	first, _, err := i.Issue(req)
	require.NoError(t, err)
	second, _, err := i.Issue(req)
	require.NoError(t, err)
	require.NoError(t, i.Revoke(context.Background(), first))
	_, err = i.ParseAndValidate(first)
	require.ErrorIs(t, err, j.ErrTokenRevoked)
	c, err := i.ParseAndValidate(second)
	require.NoError(t, err)
	require.Equal(t, "session-2", c.ID)
	for _, want := range []error{j.ErrMissingTokenID, fail} {
		raw, _, err := i.Issue(req)
		require.ErrorIs(t, err, want)
		require.Empty(t, raw)
	}
}
