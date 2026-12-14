package mysql

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

const reapDelay = 2 * time.Second

func clientOptions(username, password string) string {
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return "[client]\nuser=\"" + escape.Replace(username) + "\"\npassword=\"" + escape.Replace(password) + "\"\n"
}

func nativeCommand(ctx context.Context, executable string, paths postgres.MySQLCredentialPaths, endpoint profiles.Endpoint, flags []string) *exec.Cmd {
	// MySQL recognizes --defaults-file only in the first argument position.
	// The native hosts have no license to load user options, plugins, or OpenSSL providers.
	args := []string{
		"--defaults-file=" + paths.Options, "--no-login-paths",
		"--protocol=TCP", "--host=" + strings.ToLower(strings.TrimSpace(endpoint.Host)), "--port=" + strconv.Itoa(endpoint.Port),
		"--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=" + paths.Roots, "--tls-version=TLSv1.2,TLSv1.3",
		"--default-character-set=utf8mb4", "--plugin-dir=" + paths.Empty, "--default-auth=caching_sha2_password",
	}
	command := exec.CommandContext(ctx, executable, append(args, flags...)...)
	command.Dir = paths.Empty
	command.Env = []string{
		"HOME=" + paths.Empty, "PATH=" + paths.Empty, "LC_ALL=C", "TMPDIR=" + paths.Empty,
		"OPENSSL_CONF=" + os.DevNull, "OPENSSL_MODULES=" + filepath.Clean(paths.Empty),
	}
	command.WaitDelay = reapDelay
	return command
}

type controlFrame struct {
	lines  [restoreGrantCount + 1]string
	line   int
	column int
	result chan bool
	done   bool
}

func runDump(ctx context.Context, command *exec.Cmd, dst io.Writer) error {
	if err := nativechild.Run(ctx, command, dst); err != nil {
		return safeError(ctx, err, ErrDump)
	}
	return ctx.Err()
}

func newControlFrame(grants restoreGrants, nonce string) *controlFrame {
	frame := &controlFrame{result: make(chan bool, 1)}
	for i, grant := range grants {
		// Non-raw batch output keeps embedded newlines inside a single field
		// and doubles backslashes, including the literal underscore escape.
		frame.lines[i] = strings.ReplaceAll(grant, `\`, `\\`)
	}
	frame.lines[len(grants)] = nonce
	return frame
}

// Match the bounded control prefix without retaining stdout or exposing grants.
// Archive output arrives only after approval and is drained without inspection.
func (frame *controlFrame) Write(p []byte) (int, error) {
	for _, b := range p {
		if frame.done {
			break
		}
		want := frame.lines[frame.line]
		switch {
		case frame.column < len(want) && b == want[frame.column]:
			frame.column++
		case frame.column == len(want) && b == '\r':
			frame.column++
		case frame.column >= len(want) && b == '\n':
			frame.column = 0
			frame.line++
			if frame.line == len(frame.lines) {
				frame.done = true
				frame.result <- true
			}
		default:
			frame.done = true
			frame.result <- false
		}
	}
	return len(p), nil
}
