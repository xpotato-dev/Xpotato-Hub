//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func privateDirectory(p string) error {
	if os.Geteuid() == 0 {
		return errors.New("normal user required")
	}
	last := true
	for {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("directory")
		}
		raw, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("owner")
		}
		if last {
			if raw.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0077 != 0 {
				return errors.New("private root")
			}
		} else if (raw.Uid != 0 && raw.Uid != uint32(os.Geteuid())) || st.Mode().Perm()&0022 != 0 {
			return errors.New("ancestor")
		}
		q := filepath.Dir(p)
		if q == p {
			break
		}
		p = q
		last = false
	}
	return nil
}
func privateFile(p string) error {
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errors.New("private file")
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || raw.Uid != uint32(os.Geteuid()) || raw.Nlink != 1 {
		return errors.New("file owner")
	}
	return privateDirectory(filepath.Dir(p))
}
