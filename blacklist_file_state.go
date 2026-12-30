package jwtutils

import (
	"io"
	"os"
	"time"
)

type ioCloser = io.Closer

type appendLog struct{ *os.File }

// Windows 的追加句柄没有截断权限。单独打开路径截断，原句柄仍按 O_APPEND 写入。
func (l appendLog) Truncate(size int64) error {
	return os.Truncate(l.Name(), size)
}

type blacklistLog interface {
	io.WriteCloser
	Sync() error
	Truncate(int64) error
}

// 索引只保存绝对时间，不保留时区指针。分开存秒和纳秒，既不提前过期，
// 也不受 UnixNano 在 2262 年溢出的限制。负纳秒专用于永久吊销。
type deadline struct {
	sec  int64
	nsec int32
}

func newDeadline(t time.Time) deadline {
	if t.IsZero() {
		return deadline{nsec: -1}
	}
	return deadline{t.Unix(), int32(t.Nanosecond())}
}

func (d deadline) expired(now time.Time) bool {
	return d.nsec >= 0 && (d.sec < now.Unix() ||
		d.sec == now.Unix() && int(d.nsec) <= now.Nanosecond())
}

func (d deadline) millis() int64 {
	if d.nsec < 0 {
		return time.Time{}.UnixMilli()
	}
	return d.sec*1000 + int64(d.nsec)/1e6
}

// FileBlacklistStats 记录本次打开以来的快照结果。Entries 包含尚未清理的过期项。
// LastSnapshotError 保留最近一次失败；LastSnapshotAt 和耗时指最近一次尝试。
type FileBlacklistStats struct {
	Entries           int
	LogSize           int64
	SnapshotCount     uint64
	SnapshotErrors    uint64
	LastSnapshotAt    time.Time
	LastSnapshotCost  time.Duration
	LastSnapshotError error
}

// Stats 在释放索引锁后单独采样日志字节数，取不到文件信息时 LogSize 为 -1。
func (b *FileBlacklist) Stats() FileBlacklistStats {
	b.mu.RLock()
	s := b.stats
	s.Entries = len(b.items)
	b.mu.RUnlock()
	s.LogSize = -1
	if info, err := os.Stat(b.logPath); err == nil {
		s.LogSize = info.Size()
	}
	return s
}
