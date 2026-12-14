package nativechild

import (
	"context"
	"io"
	"os/exec"
)

// Child manages a single native command from preparation through reaping.
type Child struct {
	command  *exec.Cmd
	platform childPlatform
}

// Prepare reserves the platform resources required before setting up command pipes.
func Prepare(command *exec.Cmd) (*Child, error) {
	child := &Child{command: command}
	if err := child.prepare(); err != nil {
		return nil, err
	}
	return child, nil
}

// Cancel stops the native work and can run concurrently with Wait.
func (child *Child) Cancel() error {
	return child.command.Cancel()
}

// Run streams dump output and reaps the native command.
func Run(ctx context.Context, command *exec.Cmd, output io.Writer) error {
	child, err := Prepare(command)
	if err != nil {
		return err
	}
	defer child.Close()
	command.Stdout = child.dumpOutput(output)
	if err := child.Start(ctx); err != nil {
		return err
	}
	return child.Wait()
}
