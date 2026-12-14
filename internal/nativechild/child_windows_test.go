package nativechild

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild/testfixture"
	"golang.org/x/sys/windows"
)

func TestWindowsChildFailsClosed(t *testing.T) {
	t.Run("job-policy-and-assignment-failure", testWindowsChildAssignmentFailure)
	t.Run("cancel-before-start", func(t *testing.T) {
		f := testfixture.New(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		command := f.Command(ctx, "dump", "", "")
		child, err := Prepare(command)
		if err != nil {
			t.Fatal(err)
		}
		defer child.Close()
		if err := child.Start(ctx); !errors.Is(err, context.Canceled) || command.Process != nil {
			t.Fatalf("canceled command started a process or returned the wrong error: %v", err)
		}
		f.AssertNeverEntered(t)
	})
}

func testWindowsChildAssignmentFailure(t *testing.T) {
	f := testfixture.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	command := f.Command(ctx, "dump", "", "")
	child, err := Prepare(command)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	var flags uint32
	getHandleInformation := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
	ok, _, callErr := getHandleInformation.Call(uintptr(child.platform.job), uintptr(unsafe.Pointer(&flags)))
	if ok == 0 || flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatalf("job handle is inheritable or invalid: flags=%d error=%v", flags, callErr)
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	var pin runtime.Pinner
	pin.Pin(&limits)
	defer pin.Unpin()
	if err := windows.QueryInformationJobObject(child.platform.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); err != nil {
		t.Fatal(err)
	}
	const wantFlags = windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if got := limits.BasicLimitInformation; got.LimitFlags != wantFlags || got.ActiveProcessLimit != 1 {
		t.Fatalf("unsafe job policy: limit flags=%#x active process limit=%d", got.LimitFlags, got.ActiveProcessLimit)
	}

	// An unavailable job provokes a real assignment failure after the
	// suspended process has been created.
	child.Close()
	if err := child.Start(ctx); !errors.Is(err, errContainment) || !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatalf("assignment failure = %v", err)
	}
	if command.ProcessState == nil || command.ProcessState.Success() {
		t.Fatal("suspended process was not killed and reaped")
	}
	f.AssertNeverEntered(t)
}

func TestWindowsChildCreationControl(t *testing.T) {
	testfixture.New(t).CheckCreationControl(t)
}

func TestWindowsNativeFixtureProcess(_ *testing.T) {
	testfixture.Run(nil)
}
