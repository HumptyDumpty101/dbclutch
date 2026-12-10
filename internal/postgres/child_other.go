//go:build !darwin

package postgres

import "os/exec"

// Other systems have no registered native pair.
func configureChild(_ *exec.Cmd) {}
