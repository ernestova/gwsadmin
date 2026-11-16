//go:build windows

package main

// restrictUmask is a no-op on Windows: there is no umask, and files created under
// the user profile already inherit an ACL that is private to that user.
func restrictUmask() {}
