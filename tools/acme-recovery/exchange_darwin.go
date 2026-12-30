package main

import "golang.org/x/sys/unix"

// Exercise the same atomic exchange during local development on APFS.
func exchange(a, b string) error {
	return unix.RenamexNp(a, b, unix.RENAME_SWAP)
}
