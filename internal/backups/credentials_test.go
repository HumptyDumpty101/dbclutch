package backups

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const (
	fixtureCredentialStage = "postgres-credentials"
	fixtureCredentialRoot  = ".postgres-credentials"
	fixtureCleanJob        = "pgdump-11111111-1111-4111-8111-111111111111"
	fixtureMixedJob        = "pgdump-22222222-2222-4222-8222-222222222222"
	fixtureForeignJob      = "pgdump-33333333-3333-4333-8333-333333333333"
	fixtureForeign         = "foreign fixture contents"
)

func TestCredentialRecoveryAfterProcessExit(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)
	runCrashFixture(t, root, fixtureCredentialStage)

	staging := filepath.Join(root, fixtureCredentialRoot)
	for _, name := range []string{fixtureCleanJob, fixtureMixedJob} {
		if info, err := os.Stat(filepath.Join(staging, name, "passfile")); err != nil || info.Size() == 0 {
			t.Fatal("abrupt exit fixture failed to leave a staged file")
		}
	}
	reopened := openTestManager(t, store, root)
	mustNotExist(t, filepath.Join(staging, fixtureCleanJob))
	mustNotExist(t, filepath.Join(staging, fixtureMixedJob, "passfile"))
	for _, path := range []string{
		filepath.Join(staging, fixtureForeignJob, "passfile"),
		filepath.Join(staging, fixtureMixedJob, "foreign"),
		filepath.Join(staging, fixtureMixedJob, "roots.pem"),
		filepath.Join(root, "foreign"),
	} {
		if data, err := os.ReadFile(path); err != nil || string(data) != fixtureForeign {
			t.Fatal("credential recovery touched a foreign entry")
		}
	}
	for _, path := range []string{
		filepath.Join(staging, "pgdump-44444444-4444-4444-8444-444444444444"),
		filepath.Join(staging, fixtureMixedJob, "linked-foreign"),
	} {
		info, err := os.Lstat(path)
		if runtime.GOOS == "windows" && os.IsNotExist(err) {
			continue // Native Windows symlink creation can require a separate privilege.
		}
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatal("credential recovery touched a foreign link")
		}
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	openTestManager(t, store, root)
}

func crashWithCredentials(t *testing.T, root string) {
	t.Helper()
	staging := filepath.Join(root, fixtureCredentialRoot)
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), privateFile); err != nil {
			t.Fatal(err)
		}
	}
	for _, job := range []string{fixtureCleanJob, fixtureMixedJob, fixtureForeignJob} {
		dir := filepath.Join(staging, job)
		if err := os.Mkdir(dir, privateDir); err != nil {
			t.Fatal(err)
		}
		if job == fixtureForeignJob {
			write(filepath.Join(dir, ".dbclutch-owner"), "unrecognized marker")
			write(filepath.Join(dir, "passfile"), fixtureForeign)
			continue
		}
		write(filepath.Join(dir, ".dbclutch-owner"), "dbclutch pgdump credentials v1\n"+job+"\n")
		write(filepath.Join(dir, "passfile"), "127.0.0.1:5432:fixture:operator:synthetic")
	}
	write(filepath.Join(staging, fixtureCleanJob, "roots.pem"), "synthetic roots")
	write(filepath.Join(staging, fixtureMixedJob, "foreign"), fixtureForeign)
	// Even in a marked job, a hard link at a recognized filename is preserved.
	target := filepath.Join(root, "foreign")
	write(target, fixtureForeign)
	if err := os.Link(target, filepath.Join(staging, fixtureMixedJob, "roots.pem")); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		filepath.Join(staging, "pgdump-44444444-4444-4444-8444-444444444444"): filepath.Join(staging, fixtureForeignJob),
		filepath.Join(staging, fixtureMixedJob, "linked-foreign"):             target,
	}
	for path, target := range links {
		if err := os.Symlink(target, path); err != nil && runtime.GOOS != "windows" {
			t.Fatal(err)
		}
	}
	os.Exit(crashExit)
}
