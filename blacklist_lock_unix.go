//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package jwtutils

import (
	"os"
	"syscall"
)

func lockBlacklist(path string) (ioCloser, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, ErrFileBlacklistLocked
		}
		return nil, err
	}
	return f, nil
}
