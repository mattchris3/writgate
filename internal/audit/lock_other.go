//go:build !unix

package audit

import "os"

// lock does nothing on platforms without flock; keeping to one writer per
// log is then up to the operator.
func lock(*os.File) error { return nil }
