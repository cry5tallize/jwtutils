package jwtutils_test

import (
	"context"
	"errors"
	"testing"
	"time"

	j "github.com/cry5tallize/jwtutils"
)

func BenchmarkIssuer(b *testing.B) {
	ctx := context.Background()
	req := j.IssueTokenRequest[user]{Subject: "access", Data: user{UserID: 42}}
	i, err := j.NewIssuer[user](key)
	if err != nil {
		b.Fatal(err)
	}
	token, _, err := i.Issue(req)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Issue", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			if _, _, err := i.Issue(req); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Validate", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			if _, err := i.Validate(ctx, token); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ValidateParallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, err := i.Validate(ctx, token); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
	list, err := j.NewFileBlacklist(b.TempDir(), j.WithFileBlacklistSnapshotInterval(0))
	if err != nil {
		b.Fatal(err)
	}
	defer list.Close()
	checked, err := j.NewIssuer[user](key, j.WithBlacklist(list))
	if err != nil {
		b.Fatal(err)
	}
	revoked, _, err := i.Issue(req)
	if err != nil {
		b.Fatal(err)
	}
	if err := checked.Revoke(ctx, revoked); err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name, raw string
		want      error
	}{
		{"Active", token, nil},
		{"Revoked", revoked, j.ErrTokenRevoked},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for n := 0; n < b.N; n++ {
				if _, err := checked.Validate(ctx, tc.raw); !errors.Is(err, tc.want) {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFileRevoke(b *testing.B) {
	for _, name := range []string{"Append", "Sync"} {
		b.Run(name, func(b *testing.B) {
			list, err := j.NewFileBlacklist(b.TempDir(), j.WithFileBlacklistSyncOnWrite(name == "Sync"),
				j.WithFileBlacklistSnapshotInterval(0))
			if err != nil {
				b.Fatal(err)
			}
			ctx := context.Background()
			exp := time.Now().Add(time.Hour)
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				if err := list.Revoke(ctx, "0123456789abcdef0123456789abcdef", exp); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if err := list.Close(); err != nil {
				b.Fatal(err)
			}
		})
	}
}
