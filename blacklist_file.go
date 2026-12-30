package jwtutils

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrFileBlacklistLocked = errors.New("file blacklist directory already in use")
	ErrMissingTokenID      = errors.New("missing token id")
	ErrFileBlacklistClosed = errors.New("file blacklist is closed")
)

const (
	defaultBlacklistLogFilename      = "jwt_blacklist.log"
	defaultBlacklistSnapshotFilename = "jwt_blacklist.snapshot"
)

// 日志每行存一条记录，快照则存为同一结构的 JSON 数组。
// expire_at 使用 Unix 毫秒，不能直接填入 JWT exp 的秒数。
type fileBlacklistRecord struct {
	TokenID  string `json:"token_id"`
	ExpireAt int64  `json:"expire_at"`
}

// FileBlacklist 在内存中按 JTI 查询吊销状态，用增量日志和定期快照恢复数据。
// 同一实例可供多个 goroutine 共享。每个目录仅允许一个实例，详见 NewFileBlacklist。
// 存储键不包含签发者或用户 ID，共用黑名单的签发者须保证 JTI 互不重复。
type FileBlacklist struct {
	// 同时持锁时始终先取 writeMu，再取 mu。查询只取 mu，不等待文件同步。
	mu      sync.RWMutex
	writeMu sync.Mutex
	lock    ioCloser
	stats   FileBlacklistStats
	onError func(error)

	items        map[string]deadline
	logFile      blacklistLog
	needsNewline bool
	writeErr     error
	logPath      string
	snapshotPath string
	syncOnWrite  bool
	nowFn        func() time.Time

	snapshotTicker *time.Ticker
	stopCh         chan struct{}
	doneCh         chan struct{}
	closeOnce      sync.Once
	closeErr       error
	closed         bool
}

// FileBlacklistOption 配置文件黑名单。选项按传入顺序生效。
type FileBlacklistOption func(*fileBlacklistConfig)

// WithFileBlacklistErrorHandler 在后台快照失败时同步通知调用方。
// 回调在锁外执行，应尽快返回，不能在回调中调用等待该后台任务结束的 Close。
func WithFileBlacklistErrorHandler(fn func(error)) FileBlacklistOption {
	return func(c *fileBlacklistConfig) { c.onError = fn }
}

type fileBlacklistConfig struct {
	onError          func(error)
	logFilename      string
	snapshotFilename string
	snapshotInterval time.Duration
	syncOnWrite      bool
	nowFn            func() time.Time
}

// WithFileBlacklistLogFilename 指定增量日志文件名，默认为 jwt_blacklist.log。
// 日志路径必须与快照及其 .tmp 临时文件的路径不同。
func WithFileBlacklistLogFilename(name string) FileBlacklistOption {
	return func(cfg *fileBlacklistConfig) {
		if name != "" {
			cfg.logFilename = name
		}
	}
}

// WithFileBlacklistSnapshotFilename 指定快照文件名，默认为 jwt_blacklist.snapshot。
// 重启时应沿用原文件名，否则仅靠上次快照之后的日志无法恢复全部吊销记录。
func WithFileBlacklistSnapshotFilename(name string) FileBlacklistOption {
	return func(cfg *fileBlacklistConfig) {
		if name != "" {
			cfg.snapshotFilename = name
		}
	}
}

// WithFileBlacklistSnapshotInterval 设置快照周期，默认为一分钟。
// 非正值关闭定时任务，此时只有调用 Snapshot 或 Close 才会清理过期项并压缩日志。
func WithFileBlacklistSnapshotInterval(interval time.Duration) FileBlacklistOption {
	return func(cfg *fileBlacklistConfig) {
		cfg.snapshotInterval = interval
	}
}

// WithFileBlacklistSyncOnWrite 控制每次追加日志后是否等待文件同步，默认关闭。
// 开启可降低断电时丢失近期吊销记录的风险，但同步期间其他写入也要等待，查询仍可继续。
func WithFileBlacklistSyncOnWrite(syncOnWrite bool) FileBlacklistOption {
	return func(cfg *fileBlacklistConfig) {
		cfg.syncOnWrite = syncOnWrite
	}
}

// WithFileBlacklistNowFunc 替换判断过期时间的时钟，默认使用 time.Now。
// 测试中应与签发器共用同一时间基准，避免令牌仍有效时吊销记录已被清理。
func WithFileBlacklistNowFunc(nowFn func() time.Time) FileBlacklistOption {
	return func(cfg *fileBlacklistConfig) {
		if nowFn != nil {
			cfg.nowFn = nowFn
		}
	}
}

// NewFileBlacklist 从 dir 恢复黑名单，目录不存在时自动创建。
// Windows、Linux、macOS 和常见 BSD 使用系统文件锁，其他平台仅在进程内互斥。
// 调用方应在停止使用后调用 Close，并检查最终快照和文件关闭是否成功。
func NewFileBlacklist(dir string, opts ...FileBlacklistOption) (*FileBlacklist, error) {
	if dir == "" {
		return nil, errors.New("empty blacklist dir")
	}

	cfg := fileBlacklistConfig{
		logFilename:      defaultBlacklistLogFilename,
		snapshotFilename: defaultBlacklistSnapshotFilename,
		snapshotInterval: time.Minute,
		nowFn:            time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir blacklist dir: %w", err)
	}

	logPath := filepath.Join(dir, cfg.logFilename)
	snapshotPath := filepath.Join(dir, cfg.snapshotFilename)

	lockPath := filepath.Join(dir, ".jwtutils.lock")
	paths := []string{logPath, snapshotPath, snapshotPath + ".tmp", lockPath}
	for n, path := range paths {
		for _, other := range paths[:n] {
			if strings.EqualFold(path, other) {
				return nil, fmt.Errorf("conflicting blacklist path: %s", path)
			}
		}
	}
	lock, err := lockBlacklist(lockPath)
	if err != nil {
		return nil, fmt.Errorf("lock blacklist: %w", err)
	}
	ready := false
	defer func() {
		if !ready {
			lock.Close()
		}
	}()

	b := &FileBlacklist{
		lock:         lock,
		onError:      cfg.onError,
		items:        make(map[string]deadline),
		logPath:      logPath,
		snapshotPath: snapshotPath,
		syncOnWrite:  cfg.syncOnWrite,
		nowFn:        cfg.nowFn,
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}

	// 快照提供基线，再按写入顺序重放日志。同一 JTI 以后读到的有效记录为准。
	// 恢复完成前不启动定时任务，避免把尚未加载完整的状态写回磁盘。
	if err := b.loadSnapshot(); err != nil {
		return nil, err
	}
	if err := b.replayLog(); err != nil {
		return nil, err
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open blacklist log: %w", err)
	}
	b.logFile = appendLog{logFile}

	if cfg.snapshotInterval > 0 {
		b.snapshotTicker = time.NewTicker(cfg.snapshotInterval)
		go b.snapshotLoop()
	}

	ready = true
	return b, nil
}

// Revoke 吊销指定 JTI，直至 expireAt。零值表示永久吊销，已到期的请求直接忽略。
// 重复吊销会覆盖原到期时间，因此应传入令牌自身的过期时间。
// 本地文件操作不响应 context 取消。
func (b *FileBlacklist) Revoke(_ context.Context, tokenID string, expireAt time.Time) error {
	if tokenID == "" {
		return ErrMissingTokenID
	}
	if !expireAt.IsZero() && !expireAt.After(b.nowFn()) {
		return nil
	}

	record := fileBlacklistRecord{
		TokenID:  tokenID,
		ExpireAt: expireAt.UnixMilli(),
	}

	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if b.closed {
		return ErrFileBlacklistClosed
	}
	// 短写可能留下半条 JSON，继续追加会让后续成功写入的记录也无法恢复。
	// 先用完整快照替换损坏的日志，再允许新的吊销写入。
	if b.writeErr != nil {
		return b.writeErr
	}
	b.mu.Lock()
	// 先更新内存。即使写入或同步失败，本实例仍会拒绝该令牌；
	// 调用方收到错误时，不能假定重启后仍能恢复这次吊销。
	b.items[tokenID] = newDeadline(expireAt)
	b.mu.Unlock()
	// 旧日志末条 JSON 可能完整但缺换行；下一条记录不能直接拼在它后面。
	if b.needsNewline {
		if _, err := b.logFile.Write([]byte{'\n'}); err != nil {
			return err
		}
		b.needsNewline = false
	}
	if _, err := b.logFile.Write(append(payload, '\n')); err != nil {
		b.writeErr = fmt.Errorf("append blacklist log (snapshot required): %w", err)
		return b.writeErr
	}
	if b.syncOnWrite {
		if err := b.logFile.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// IsRevoked 只查询内存，不访问磁盘。返回错误时，调用方不能将 false 视为放行依据。
func (b *FileBlacklist) IsRevoked(_ context.Context, tokenID string) (bool, error) {
	if tokenID == "" {
		return false, ErrMissingTokenID
	}

	now := b.nowFn()

	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return false, ErrFileBlacklistClosed
	}
	expireAt, ok := b.items[tokenID]

	if !ok {
		return false, nil
	}
	// 到期即失效，无需等待下一次快照。删除留给快照统一处理，查询只需读锁。
	if expireAt.expired(now) {
		return false, nil
	}
	return true, nil
}

// Snapshot 将仍有效的吊销记录写入快照，再清空增量日志。期间暂停吊销，查询只在清理过期项时短暂等待。
func (b *FileBlacklist) Snapshot() error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()

	if b.closed {
		return ErrFileBlacklistClosed
	}
	return b.snapshotLocked()
}

// snapshotLocked 要求调用方持有写锁，供手动快照、定时任务和关闭流程共用。
func (b *FileBlacklist) snapshotLocked() (err error) {
	start := time.Now()
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.stats.LastSnapshotAt = time.Now()
		b.stats.LastSnapshotCost = time.Since(start)
		if err != nil {
			b.stats.SnapshotErrors++
			b.stats.LastSnapshotError = err
		} else {
			b.stats.SnapshotCount++
		}
	}()
	// 先在同一目录写临时文件，避免编码或同步失败时破坏上一份快照。
	tmpPath := b.snapshotPath + ".tmp"

	file, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open snapshot tmp: %w", err)
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(tmpPath)
	}()

	if err := b.writeSnapshot(file); err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync snapshot: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close snapshot: %w", err)
	}

	// 必须先替换快照，再截断日志。若进程在两步之间退出，重启时会重放
	// 已写入快照的记录；按 JTI 覆盖写入不会为同一令牌产生多份条目。
	if err := os.Rename(tmpPath, b.snapshotPath); err != nil {
		return fmt.Errorf("rename snapshot: %w", err)
	}

	// 保留 O_APPEND 句柄，截断失败也不会留下已关闭的日志句柄。
	if err := b.logFile.Truncate(0); err != nil {
		return fmt.Errorf("truncate blacklist log: %w", err)
	}
	b.needsNewline = false
	b.writeErr = nil
	return nil
}

// Close 停止定时任务，执行最后一次快照并关闭日志。重复调用返回首次关闭的结果。
func (b *FileBlacklist) Close() error {
	b.closeOnce.Do(func() {
		// 必须在获取写锁前等待后台任务退出。它可能已收到定时事件，
		// 正等待同一把锁执行 Snapshot，此时持锁等待 doneCh 会死锁。
		close(b.stopCh)
		if b.snapshotTicker != nil {
			<-b.doneCh
		}

		b.writeMu.Lock()
		defer b.writeMu.Unlock()
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()

		if err := b.snapshotLocked(); err != nil {
			b.closeErr = err
		}
		if b.logFile != nil {
			if err := b.logFile.Close(); err != nil {
				b.closeErr = errors.Join(b.closeErr, err)
			}
			b.logFile = nil
		}
		if err := b.lock.Close(); err != nil {
			b.closeErr = errors.Join(b.closeErr, err)
		}
	})
	return b.closeErr
}

func (b *FileBlacklist) snapshotLoop() {
	defer close(b.doneCh)
	for {
		select {
		case <-b.snapshotTicker.C:
			if err := b.Snapshot(); err != nil && b.onError != nil {
				b.onError(err)
			}
		case <-b.stopCh:
			b.snapshotTicker.Stop()
			return
		}
	}
}

// writeMu 已排除其他写入。逐条输出同一个 JSON 数组，不在堆上构造完整快照。
// 只在删除过期项时独占索引，慢磁盘不会拖住查询。
func (b *FileBlacklist) writeSnapshot(dst io.Writer) error {
	now := b.nowFn()
	w := bufio.NewWriterSize(dst, 64*1024)
	enc := json.NewEncoder(w)
	if err := w.WriteByte('['); err != nil {
		return err
	}
	first := true
	var record fileBlacklistRecord
	for id, exp := range b.items {
		if exp.expired(now) {
			b.mu.Lock()
			delete(b.items, id)
			b.mu.Unlock()
			continue
		}
		if !first {
			if err := w.WriteByte(','); err != nil {
				return err
			}
		}
		first = false
		record = fileBlacklistRecord{TokenID: id, ExpireAt: exp.millis()}
		if err := enc.Encode(&record); err != nil {
			return err
		}
	}
	if _, err := w.WriteString("]\n"); err != nil {
		return err
	}
	return w.Flush()
}

// loadSnapshot 允许首次启动时没有快照，也将空文件视为空快照。
// 其他解码错误会中止启动，因为日志可能已在上一次快照后截断。
func (b *FileBlacklist) loadSnapshot() error {
	file, err := os.Open(b.snapshotPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open snapshot: %w", err)
	}
	defer file.Close()

	dec := json.NewDecoder(file)
	start, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open snapshot array: %w", err)
	}
	if start != json.Delim('[') {
		return errors.New("expected blacklist snapshot array")
	}
	now := b.nowFn()
	var record fileBlacklistRecord
	for dec.More() {
		record = fileBlacklistRecord{}
		if err := dec.Decode(&record); err != nil {
			return fmt.Errorf("decode snapshot: %w", err)
		}
		exp := unixMilliTime(record.ExpireAt)
		if exp.IsZero() || exp.After(now) {
			b.items[record.TokenID] = newDeadline(exp)
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("close snapshot array: %w", err)
	}
	return nil
}

// replayLog 逐行恢复增量记录。遇到损坏的非空行（包括只写了一半的末行）
// 就返回错误，避免跳过一次吊销后误放行仍有效的令牌。
func (b *FileBlacklist) replayLog() error {
	file, err := os.Open(b.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open blacklist log: %w", err)
	}
	defer file.Close()

	now := b.nowFn()
	// ReadBytes 不受 Scanner 默认单行长度限制，兼容较长的自定义 JTI。
	reader := bufio.NewReader(file)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read blacklist log: %w", err)
		}
		if len(line) > 0 && string(line) != "\n" && string(line) != "\r\n" {
			var record fileBlacklistRecord
			if err := json.Unmarshal(line, &record); err != nil {
				return fmt.Errorf("decode blacklist log: %w", err)
			}
			exp := unixMilliTime(record.ExpireAt)
			if exp.IsZero() || exp.After(now) {
				b.items[record.TokenID] = newDeadline(exp)
			}
		}
		if errors.Is(err, io.EOF) {
			b.needsNewline = len(line) != 0
			return nil
		}
	}
}

// unixMilliTime 将磁盘上的 0 也解释为永久吊销。Go 的零时间调用 UnixMilli
// 得到的是负数，由 time.UnixMilli 还原后同样满足 IsZero。
func unixMilliTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}
