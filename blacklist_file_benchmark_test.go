package jwtutils

import (
	"context"
	"fmt"
	"sort"
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkBlacklist(b *testing.B) {
	ctx := context.Background()
	for _, size := range []int{1000, 10000, 100000, 1000000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			list, err := NewFileBlacklist(b.TempDir(), WithFileBlacklistSnapshotInterval(0))
			if err != nil {
				b.Fatal(err)
			}
			defer list.Close()
			ids := make([]string, size)
			for n := range ids {
				ids[n] = fmt.Sprintf("%032d", n)
				if err := list.Revoke(ctx, ids[n], time.Time{}); err != nil {
					b.Fatal(err)
				}
			}
			b.Run("Miss", func(b *testing.B) {
				for n := 0; n < b.N; n++ {
					if ok, err := list.IsRevoked(ctx, "missing"); err != nil || ok {
						b.Fatal(ok, err)
					}
				}
			})
			b.Run("Replay", func(b *testing.B) {
				for n := 0; n < b.N; n++ {
					copy := FileBlacklist{nowFn: time.Now, logPath: list.logPath, items: make(map[string]deadline)}
					if err := copy.replayLog(); err != nil || len(copy.items) != size {
						b.Fatal(len(copy.items), err)
					}
				}
			})
			for _, writes := range []int{0, 1, 5, 10, 50} {
				b.Run(fmt.Sprintf("Write%d", writes), func(b *testing.B) {
					var seed atomic.Uint64
					b.RunParallel(func(pb *testing.PB) {
						n := int(seed.Add(37))
						for pb.Next() {
							n++
							id := ids[n%size]
							if n%100 < writes {
								if err := list.Revoke(ctx, id, time.Time{}); err != nil {
									b.Error(err)
									return
								}
							} else if ok, err := list.IsRevoked(ctx, id); err != nil || !ok {
								b.Errorf("lost %s: %v", id, err)
								return
							}
						}
					})
				})
			}
			b.Run("Snapshot", func(b *testing.B) {
				for n := 0; n < b.N; n++ {
					if err := list.Snapshot(); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Load", func(b *testing.B) {
				if err := list.Snapshot(); err != nil {
					b.Fatal(err)
				}
				b.ResetTimer()
				for n := 0; n < b.N; n++ {
					copy := FileBlacklist{nowFn: time.Now, snapshotPath: list.snapshotPath, items: make(map[string]deadline)}
					if err := copy.loadSnapshot(); err != nil || len(copy.items) != size {
						b.Fatal(len(copy.items), err)
					}
				}
			})
			b.Run("ReadDuringSnapshot", func(b *testing.B) {
				stop, done := make(chan struct{}), make(chan error, 1)
				go func() {
					for {
						select {
						case <-stop:
							done <- nil
							return
						default:
							if err := list.Snapshot(); err != nil {
								done <- err
								return
							}
						}
					}
				}()
				defer func() {
					close(stop)
					if err := <-done; err != nil {
						b.Error(err)
					}
				}()
				// Windows 上时钟步长可能达到 0.5 ms，统计整批查询的耗时。
				const batch = 32768
				samples := make([]int64, 0, min(b.N, 100000))
				stride := (b.N + cap(samples) - 1) / cap(samples)
				b.ResetTimer()
				for n := 0; n < b.N; n++ {
					start := time.Now()
					for k := 0; k < batch; k++ {
						if ok, err := list.IsRevoked(ctx, ids[(n*batch+k)%size]); err != nil || !ok {
							b.Fatal(ok, err)
						}
					}
					if n%stride == 0 {
						samples = append(samples, time.Since(start).Nanoseconds())
					}
				}
				b.StopTimer()
				sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
				for _, p := range []int{50, 95, 99, 100} {
					b.ReportMetric(float64(samples[(len(samples)-1)*p/100]), fmt.Sprintf("p%d-ns/batch", p))
				}
			})
		})
	}
}

func BenchmarkBlacklistGrowth(b *testing.B) {
	ctx := context.Background()
	now := time.Now()
	list, err := NewFileBlacklist(b.TempDir(), WithFileBlacklistSnapshotInterval(0),
		WithFileBlacklistNowFunc(func() time.Time { return now }))
	if err != nil {
		b.Fatal(err)
	}
	defer list.Close()
	exp := now.Add(time.Second)
	if err := list.Revoke(ctx, "expired", exp); err != nil {
		b.Fatal(err)
	}
	now = exp
	b.Run("Expired", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			if ok, err := list.IsRevoked(ctx, "expired"); ok || err != nil {
				b.Fatal(ok, err)
			}
		}
	})
	var next atomic.Uint64
	b.Run("UniqueParallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				id := fmt.Sprintf("%032d", next.Add(1))
				if err := list.Revoke(ctx, id, time.Time{}); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
}
