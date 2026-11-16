//go:build !windows

package main

import "syscall"

// restrictUmask makes every file and directory the CLI creates private to the
// current user (the equivalent of `umask 077`).
func restrictUmask() { syscall.Umask(0o077) }
