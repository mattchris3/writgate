//go:build unix

package audit

import (
	"os"
	"syscall"
)

// lock takes an exclusive lock on f without waiting. The lock is released
// when the file is closed or the process exits, however it exits.
func lock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
