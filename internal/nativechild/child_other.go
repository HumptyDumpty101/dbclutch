//go:build !windows

package nativechild

import (
	"context"
	"io"
)

type childPlatform struct{}

func (child *Child) prepare() error { return nil }

// Start launches the prepared command.
func (child *Child) Start(_ context.Context) error { return child.command.Start() }

// Wait reaps the command and releases its pipes.
func (child *Child) Wait() error { return child.command.Wait() }

// Close releases any remaining platform resources.
func (child *Child) Close() {}

func (child *Child) dumpOutput(output io.Writer) io.Writer { return output }
