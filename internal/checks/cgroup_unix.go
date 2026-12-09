//go:build unix

package checks

import "syscall"

// accessWritable asks the kernel whether this process may write p
// (access(2) with W_OK: file permissions, and EROFS for a read-only mount).
// Nothing is opened.
func accessWritable(p string) bool {
	return syscall.Access(p, 0x2) == nil // W_OK
}
