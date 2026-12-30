//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package jwtutils

import "sync"

// 无 flock 支持的平台仅防止同一进程重复打开。
var openBlacklistPaths sync.Map

type processLock string

func lockBlacklist(path string) (ioCloser, error) {
	if _, loaded := openBlacklistPaths.LoadOrStore(path, true); loaded {
		return nil, ErrFileBlacklistLocked
	}
	return processLock(path), nil
}

func (p processLock) Close() error {
	openBlacklistPaths.Delete(string(p))
	return nil
}
