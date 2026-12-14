package nativechild

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const jobExitCode = 1

var (
	errContainment       = errors.New("could not establish Windows native child containment")
	getProcessIDOfThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread")
)

type childPlatform struct {
	mu       sync.Mutex
	job      windows.Handle
	stopping bool
	stopErr  error
}

func (child *Child) prepare() error {
	command := child.command
	if command.SysProcAttr != nil || !filepath.IsAbs(command.Path) {
		return errContainment
	}
	if err := getProcessIDOfThread.Find(); err != nil {
		return errors.Join(errContainment, err)
	}
	// Windows associates ordinary CreateProcess children with the parent's
	// immediate job. The root fills its only slot, and breakaway is disabled.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return errors.Join(errContainment, err)
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	limits.BasicLimitInformation.ActiveProcessLimit = 1
	// The x/sys job wrappers take uintptr values instead of Go pointers.
	var pin runtime.Pinner
	pin.Pin(&limits)
	defer pin.Unpin()
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return errors.Join(errContainment, err, windows.CloseHandle(job))
	}
	child.platform.job = job
	// The tools use Go's explicit standard handles. Detaching also avoids
	// creating a console host during launch from the desktop app.
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED | windows.DETACHED_PROCESS}
	command.Cancel = child.platform.terminate
	return nil
}

// Start admits a suspended command to the job before its primary thread can run.
func (child *Child) Start(ctx context.Context) error {
	if err := child.command.Start(); err != nil {
		return err
	}
	var launchErr error
	process := child.command.Process
	handleErr := process.WithHandle(func(handle uintptr) {
		launchErr = child.platform.admit(ctx, windows.Handle(handle), uint32(process.Pid))
	})
	if err := errors.Join(handleErr, launchErr); err != nil {
		// The process may never have joined the job. Kill the exact suspended
		// root as well, and give os/exec its one Wait on this path.
		// Both stop requests can race with an exit. The admission failure and
		// exact wait are authoritative, so the stop requests are best effort.
		_ = child.Cancel()
		_ = process.Kill()
		return errors.Join(errContainment, err, child.Wait())
	}
	return nil
}

func (platform *childPlatform) admit(ctx context.Context, process windows.Handle, pid uint32) error {
	platform.mu.Lock()
	defer platform.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if platform.stopping {
		return errContainment
	}
	if err := windows.AssignProcessToJobObject(platform.job, process); err != nil {
		return err
	}

	// os/exec keeps the process handle but closes the original thread handle.
	// With user code still suspended there must be one thread to resume.
	thread, err := suspendedThread(process, pid)
	if err != nil {
		return err
	}
	defer func() {
		// The thread handle does not control the job lifetime. Release it on
		// a best-effort basis so cleanup cannot change the admission result.
		_ = windows.CloseHandle(thread)
	}()

	if err := ctx.Err(); err != nil {
		return err
	}
	count, err := windows.ResumeThread(thread)
	if err != nil || count != 1 {
		return errors.Join(errContainment, err)
	}
	return nil
}

func suspendedThread(process windows.Handle, pid uint32) (windows.Handle, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return 0, err
	}
	defer func() {
		// Enumeration determines admission. Releasing the temporary snapshot
		// is best effort since its handle does not control the root or job.
		_ = windows.CloseHandle(snapshot)
	}()

	var tid uint32
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.Size < uint32(unsafe.Offsetof(entry.OwnerProcessID)+unsafe.Sizeof(entry.OwnerProcessID)) {
			return 0, errContainment
		}
		if entry.OwnerProcessID == pid {
			if tid != 0 {
				return 0, errContainment
			}
			tid = entry.ThreadID
		}
		entry.Size = uint32(unsafe.Sizeof(entry))
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) || tid == 0 {
		return 0, errors.Join(errContainment, err)
	}
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, tid)
	if err != nil {
		return 0, err
	}
	// A zero owner already fails the identity check. The native last-error
	// value is unnecessary because the command is rejected on any mismatch.
	owner, _, _ := getProcessIDOfThread.Call(uintptr(thread))
	status, err := windows.WaitForSingleObject(process, 0)
	if err != nil || status != uint32(windows.WAIT_TIMEOUT) || uint32(owner) != pid {
		return 0, errors.Join(errContainment, err, windows.CloseHandle(thread))
	}
	return thread, nil
}

func (platform *childPlatform) terminate() error {
	platform.mu.Lock()
	defer platform.mu.Unlock()
	if platform.stopping {
		if platform.stopErr != nil {
			return platform.stopErr
		}
		return os.ErrProcessDone
	}
	if platform.job == 0 {
		return os.ErrProcessDone
	}
	platform.stopping = true
	if err := windows.TerminateJobObject(platform.job, jobExitCode); err != nil {
		// Closing the last handle provides the kernel's second termination path.
		platform.stopErr = errors.Join(err, windows.CloseHandle(platform.job))
		platform.job = 0
	}
	return platform.stopErr
}

// Wait reaps the root and releases the command's pipes.
func (child *Child) Wait() error {
	command := child.command
	waitErr := command.Wait()
	if command.ProcessState != nil {
		// Go's Windows Process.Wait uses WaitForSingleObject on the exact
		// process handle. The root can no longer hold the credential files.
		return waitErr
	}
	// Go retains its handle if the native wait or exit-status lookup fails.
	// Stop the job and confirm exit on that handle without a second Cmd.Wait.
	// Both stop requests are best effort because the root can have already
	// exited. Keep the original wait error and verify the exact exit below.
	_ = child.Cancel()
	_ = command.Process.Kill()
	var rootErr error
	handleErr := command.Process.WithHandle(func(handle uintptr) {
		status, err := windows.WaitForSingleObject(windows.Handle(handle), windows.INFINITE)
		if status != windows.WAIT_OBJECT_0 {
			rootErr = errors.Join(errContainment, err)
		}
	})
	return errors.Join(waitErr, handleErr, rootErr, command.Process.Release())
}

// Close releases the job after reaping or when the command failed to launch.
func (child *Child) Close() {
	platform := &child.platform
	platform.mu.Lock()
	defer platform.mu.Unlock()
	if platform.job != 0 {
		// Callers defer Close after launch failure or after reaping the root.
		// The job release is best effort at that point. Preserve the caller's
		// launch, exit or pipeline result since this deferred cleanup has no
		// error channel.
		_ = windows.CloseHandle(platform.job)
		platform.job = 0
	}
}

type dumpWriter struct {
	io.Writer
	cancel func() error
}

func (dst dumpWriter) Write(p []byte) (int, error) {
	n, err := dst.Writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		// os/exec normally reports copy errors only after process exit. The
		// child can still be blocked writing the same pipe at that point.
		// Cancellation is best effort here. Preserve the destination error
		// and let the command wait reap the root even if it already exited.
		_ = dst.cancel()
	}
	return n, err
}

func (child *Child) dumpOutput(output io.Writer) io.Writer {
	return dumpWriter{Writer: output, cancel: child.Cancel}
}
