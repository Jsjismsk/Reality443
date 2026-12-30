package main

import "golang.org/x/sys/unix"

// The new chain, key and metadata must become visible as a single unit.
func exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}
