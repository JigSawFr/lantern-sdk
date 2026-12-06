// SPDX-License-Identifier: MIT

// Package fsx writes files the way the SDK means them: a part file that never follows a symlink, an
// fsync before the rename that publishes it, and the directory's fsync after.
package fsx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// OpenPart opens the part file of a download for writing, mode mode when it is created. It refuses
// a name that is already a symlink or anything but a regular file (a planted link would redirect the
// write), and truncates when trunc is set; a resumed part keeps its bytes.
func OpenPart(path string, mode os.FileMode, trunc bool) (*os.File, error) {
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	flags := os.O_WRONLY | os.O_CREATE | noFollow
	if trunc {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, mode)
	if err != nil {
		return nil, err
	}
	// Between the check and the open, a link could have been put there on a system without
	// O_NOFOLLOW: check what was opened.
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

// Commit makes what f holds durable, closes it and renames part to dest, then syncs the directory
// (where the system allows it) so that the rename survives a crash. f is closed in every case.
func Commit(f *os.File, part, dest string) error {
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(part, dest); err != nil {
		return err
	}
	SyncDir(filepath.Dir(dest))
	return nil
}

// SyncDir flushes a directory entry, best effort: some systems refuse to open or sync a directory.
func SyncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	d.Sync()
	d.Close()
}

// WriteFile writes data at path through a temporary file made with a name nobody can guess, mode
// mode (before the umask), synced, then renamed over path. A missing parent directory is made.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lantern-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // after the rename, there is nothing left to remove
	if err := tmp.Chmod(mode); err != nil && !errors.Is(err, os.ErrInvalid) {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	return Commit(tmp, name, path)
}
