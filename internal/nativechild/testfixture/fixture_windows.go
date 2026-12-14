// Package testfixture provides synthetic native children for Windows tests.
package testfixture

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"golang.org/x/sys/windows"
)

const (
	modeEnv       = "DBCLUTCH_TEST_CONTAINMENT_MODE"
	secretEnv     = "DBCLUTCH_TEST_CREDENTIAL_PATH"
	controlDirEnv = "DBCLUTCH_TEST_CONTROL_DIRECTORY"
	workDirEnv    = "DBCLUTCH_TEST_WORK_DIRECTORY"
	testFlag      = "-test.run=^TestWindowsNativeFixtureProcess$"
	started       = "entered"
	childEntered  = "child-entered"
	ready         = "root-ready"
	release       = "release"
	replay        = "replay-started"
	Payload       = "archive"
	ExitCode      = 17
)

type Fixture struct {
	dir        string
	executable string
}

// New reserves a temporary fixture directory.
func New(t *testing.T) Fixture {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Fixture{dir: t.TempDir(), executable: executable}
}

// CredentialRoot opens the protected app-data fixture root.
func CredentialRoot(t *testing.T) *os.Root {
	t.Helper()
	dir, err := privatefs.OpenDirectory(filepath.Join(t.TempDir(), "managed"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	root, err := dir.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Errorf("close synthetic credential root: %v", err)
		}
	})
	return root
}

// Command builds a synthetic invocation of the test executable.
func (f Fixture) Command(ctx context.Context, mode, credential, workDir string) *exec.Cmd {
	if workDir == "" {
		workDir = f.dir
	}
	command := exec.CommandContext(ctx, f.executable, testFlag)
	command.Dir = workDir
	command.Env = []string{
		modeEnv + "=" + mode, secretEnv + "=" + credential,
		controlDirEnv + "=" + f.dir, workDirEnv + "=" + workDir, "PATH=",
	}
	command.WaitDelay = 2 * time.Second
	return command
}

// AssertNeverEntered checks the first user-code side effect in the fixture.
func (f Fixture) AssertNeverEntered(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(f.dir, started)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uncontained command reached fixture code: %v", err)
	}
}

// Release lets the fixture root proceed after the test has captured its process handle.
func (f Fixture) Release(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, release), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// WaitReplay waits until the synthetic tool has consumed the first replay byte.
func (f Fixture) WaitReplay(t *testing.T) {
	t.Helper()
	if _, err := readWhenPresent(filepath.Join(f.dir, replay), 5*time.Second); err != nil {
		t.Fatalf("restore did not begin replay before cancellation: %v", err)
	}
}

// Root returns a held handle after the root has verified child denial and locked its credential.
func (f Fixture) Root(t *testing.T) windows.Handle {
	t.Helper()
	content, err := readWhenPresent(filepath.Join(f.dir, ready), 5*time.Second)
	if err != nil {
		t.Fatalf("root did not confirm quota denial, detached launch and credential access: %v", err)
	}
	pid, err := strconv.ParseUint(string(content), 10, 32)
	if err != nil || pid == 0 {
		t.Fatal("invalid synthetic root PID")
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		status, err := windows.WaitForSingleObject(handle, 0)
		switch {
		case err != nil:
			t.Errorf("poll synthetic root during cleanup: status=%d error=%v", status, err)
		case status == uint32(windows.WAIT_TIMEOUT):
			terminateErr := windows.TerminateProcess(handle, 1)
			status, err = windows.WaitForSingleObject(handle, 2000)
			if err != nil || status != windows.WAIT_OBJECT_0 {
				t.Errorf("wait for synthetic root during cleanup: status=%d error=%v terminate error=%v", status, err, terminateErr)
			} else if terminateErr != nil {
				// The root may have exited between the poll and termination.
				t.Logf("terminate synthetic root during cleanup: %v (root exit confirmed)", terminateErr)
			}
		case status != windows.WAIT_OBJECT_0:
			t.Errorf("unexpected synthetic root cleanup poll status: %d", status)
		}
		if err := windows.CloseHandle(handle); err != nil {
			t.Errorf("close synthetic root handle: %v", err)
		}
	})
	if status, err := windows.WaitForSingleObject(handle, 0); err != nil || status != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("root exited before its handle was captured: status=%d error=%v", status, err)
	}
	return handle
}

// AssertStopped checks the command identity, exact root signal and child canary.
func (f Fixture) AssertStopped(t *testing.T, root windows.Handle, command *exec.Cmd) {
	t.Helper()
	pid, err := windows.GetProcessId(root)
	if err != nil || command == nil || command.Process == nil || uint32(command.Process.Pid) != pid {
		t.Fatalf("observed process was not the runner root: pid=%d error=%v", pid, err)
	}
	if status, err := windows.WaitForSingleObject(root, 0); err != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("runner returned before root exit: status=%d error=%v", status, err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, childEntered)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused child reached fixture code: %v", err)
	}
}

// CheckCreationControl proves the same direct child invocation can run outside the capped job.
func (f Fixture) CheckCreationControl(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := f.Command(ctx, "creation-control", "", "").Run(); err != nil {
		t.Fatalf("ordinary direct child control failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, childEntered)); err != nil {
		t.Fatalf("ordinary direct child did not write its canary: %v", err)
	}
}

func readWhenPresent(path string, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(path)
		if !errors.Is(err, os.ErrNotExist) || time.Now().After(deadline) {
			return data, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Run simulates a native root and probes whether Windows admits an ordinary direct child.
func Run(gate func(*bufio.Reader) error) {
	mode := os.Getenv(modeEnv)
	if mode == "" {
		return
	}
	dir := os.Getenv(controlDirEnv)
	if mode == "child" {
		if err := os.WriteFile(filepath.Join(dir, childEntered), nil, 0o600); err != nil {
			os.Exit(91)
		}
		os.Exit(0)
	}
	if err := os.WriteFile(filepath.Join(dir, started), nil, 0o600); err != nil {
		os.Exit(92)
	}
	if mode == "creation-control" {
		if err := tryDirectChild(dir); err != nil {
			os.Exit(93)
		}
		os.Exit(0)
	}
	// A detached process has no console code page. Its zero result matters
	// here even when the API also reports an error for the missing console.
	if cp, _ := windows.GetConsoleCP(); cp != 0 {
		os.Exit(101)
	}
	if cwd, err := os.Getwd(); err != nil || !strings.EqualFold(filepath.Clean(cwd), filepath.Clean(os.Getenv(workDirEnv))) {
		os.Exit(102)
	}
	if err := tryDirectChild(dir); !errors.Is(err, windows.ERROR_NOT_ENOUGH_QUOTA) {
		os.Exit(93)
	}
	// Hold a non-inheritable handle without delete sharing until the kernel
	// exits the root, including when a pipeline error or cancellation kills it.
	if err := lockCredential(os.Getenv(secretEnv)); err != nil {
		os.Exit(103)
	}
	pending := filepath.Join(dir, "root-pending")
	if err := os.WriteFile(pending, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		os.Exit(104)
	}
	if err := os.Rename(pending, filepath.Join(dir, ready)); err != nil {
		os.Exit(105)
	}
	if _, err := readWhenPresent(filepath.Join(dir, release), 12*time.Second); err != nil {
		os.Exit(94)
	}
	if _, err := io.WriteString(os.Stderr, strings.Repeat("synthetic diagnostic\n", 8192)); err != nil {
		os.Exit(95)
	}
	if strings.HasPrefix(mode, "dump") {
		if _, err := io.WriteString(os.Stdout, Payload); err != nil {
			os.Exit(96)
		}
	} else {
		input := bufio.NewReader(os.Stdin)
		if gate != nil {
			if err := gate(input); err != nil {
				os.Exit(97)
			}
		}
		if mode == "restore-blocked" {
			// A one-byte read proves stdin delivery began. The remainder of the
			// test stream exceeds pipe capacity and this child stops reading.
			if _, err := input.ReadByte(); err != nil {
				os.Exit(98)
			}
			if err := os.WriteFile(filepath.Join(dir, replay), nil, 0o600); err != nil {
				os.Exit(99)
			}
		} else {
			body, err := io.ReadAll(io.LimitReader(input, int64(len(Payload)+1)))
			if err != nil || string(body) != Payload {
				os.Exit(100)
			}
		}
	}
	switch mode {
	case "restore-blocked", "dump-blocked":
		time.Sleep(12 * time.Second)
		os.Exit(99)
	case "dump-exit", "restore-exit":
		os.Exit(ExitCode)
	}
	os.Exit(0)
}

func tryDirectChild(dir string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, testFlag)
	command.Env = []string{modeEnv + "=child", controlDirEnv + "=" + dir, "PATH="}
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	return command.Run()
}

func lockCredential(credential string) error {
	name, err := windows.UTF16PtrFromString(credential)
	if err != nil {
		return err
	}
	_, err = windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	return err
}

var markerPattern = regexp.MustCompile(`,0x([a-f0-9]{64}),'refused'\);$`)

// Gate responds to the bounded control prelude with a synthetic grants frame and nonce.
func Gate(input *bufio.Reader, lines int, prefix string) error {
	var marker []string
	for range lines {
		line, err := input.ReadString('\n')
		if err != nil {
			return err
		}
		marker = markerPattern.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
	}
	if len(marker) != 2 {
		return errors.New("missing synthetic control marker")
	}
	value, err := hex.DecodeString(marker[1])
	if err != nil {
		return err
	}
	_, err = io.WriteString(os.Stdout, prefix+string(value)+"\n")
	return err
}
