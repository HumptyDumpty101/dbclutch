package testfixture

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type Stage func(func(credential, workDir string) error) error
type Dump func(context.Context, *exec.Cmd, io.Writer) error
type Restore[Outcome comparable] func(context.Context, context.CancelFunc, *exec.Cmd, io.Reader, int64) (Outcome, error)

type RestoreResults[Outcome comparable] struct {
	Success, Partial Outcome
	Native, Replay   error
}

// CheckDump exercises the production dump runner against synthetic Windows children.
func CheckDump(t *testing.T, stage Stage, run Dump, dumpErr error) {
	t.Helper()
	for _, tc := range []struct {
		name, mode string
		want       error
		exitCode   int
	}{
		{"normal-root-exit", "dump", nil, 0},
		{"nonzero-root-exit", "dump-exit", dumpErr, ExitCode},
		{"short-destination-write", "dump-blocked", dumpErr, -1},
		{"cancel", "dump-blocked", context.Canceled, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			var credential string
			var output bytes.Buffer
			var wantOutput io.Writer = &output
			if tc.name == "short-destination-write" {
				wantOutput = shortWriter{}
			}
			var command *exec.Cmd
			var result error
			done := make(chan error, 1)
			go func() {
				done <- stage(func(path, workDir string) error {
					credential = path
					command = f.Command(ctx, tc.mode, path, workDir)
					result = run(ctx, command, wantOutput)
					return nil
				})
			}()
			root := f.Root(t)
			if tc.want == context.Canceled {
				cancel()
			} else {
				f.Release(t)
			}
			if err := await(t, done); err != nil {
				t.Fatal("credential cleanup failed")
			}
			f.AssertStopped(t, root, command)
			assertResult(t, command, result, tc.want, tc.exitCode, credential)
			if tc.exitCode >= 0 && output.String() != Payload {
				t.Fatal("dump did not preserve root output")
			}
		})
	}
}

type shortWriter struct{}

func (shortWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

// CheckRestore exercises replay, status mapping, root exit and credential cleanup.
func CheckRestore[Outcome comparable](t *testing.T, stage Stage, run Restore[Outcome], want RestoreResults[Outcome]) {
	t.Helper()
	for _, tc := range []struct {
		name, mode string
		outcome    Outcome
		want       error
		exitCode   int
	}{
		{"normal-root-exit", "restore", want.Success, nil, 0},
		{"nonzero-root-exit", "restore-exit", want.Partial, want.Native, ExitCode},
		{"failed-input", "restore-blocked", want.Partial, want.Replay, -1},
		{"cancel-slow-input", "restore-blocked", want.Partial, context.Canceled, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			childCtx, stopChild := context.WithCancel(ctx)
			defer stopChild()
			reader := &replayReader{Reader: strings.NewReader(Payload), ready: make(chan struct{})}
			size := int64(len(Payload))
			switch tc.name {
			case "failed-input":
				reader.Reader = errorReader{}
			case "cancel-slow-input":
				size = 1 << 20
				reader.Reader = bytes.NewReader(make([]byte, size))
			}
			var credential string
			var command *exec.Cmd
			var result error
			var outcome Outcome
			done := make(chan error, 1)
			defer reader.release()
			go func() {
				done <- stage(func(path, workDir string) error {
					credential = path
					command = f.Command(childCtx, tc.mode, path, workDir)
					outcome, result = run(ctx, stopChild, command, reader, size)
					return nil
				})
			}()
			root := f.Root(t)
			f.Release(t)
			reader.release()
			if tc.want == context.Canceled {
				f.WaitReplay(t)
				cancel()
			}
			if err := await(t, done); err != nil {
				t.Fatal("credential cleanup failed")
			}
			f.AssertStopped(t, root, command)
			assertResult(t, command, result, tc.want, tc.exitCode, credential)
			if outcome != tc.outcome {
				t.Fatalf("restore outcome = %v, want %v", outcome, tc.outcome)
			}
		})
	}
}

type replayReader struct {
	io.Reader
	ready   chan struct{}
	unblock sync.Once
}

func (input *replayReader) Read(p []byte) (int, error) {
	<-input.ready
	return input.Reader.Read(p)
}

func (input *replayReader) release() {
	input.unblock.Do(func() { close(input.ready) })
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func await(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("runner failed to return after the terminal event")
		return nil
	}
}

func assertResult(t *testing.T, command *exec.Cmd, result, wanted error, exitCode int, credential string) {
	t.Helper()
	if !errors.Is(result, wanted) || command == nil || command.ProcessState == nil {
		t.Fatalf("runner did not reap with expected result: reaped=%t result=%v want=%v",
			command != nil && command.ProcessState != nil, result, wanted)
	}
	if exitCode >= 0 && exitCode != command.ProcessState.ExitCode() {
		t.Fatalf("exit code = %d, want %d", command.ProcessState.ExitCode(), exitCode)
	}
	if _, err := os.Stat(filepath.Dir(credential)); !errors.Is(err, os.ErrNotExist) {
		t.Error("credential directory survived root cleanup")
	}
}
