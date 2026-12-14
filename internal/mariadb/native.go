package mariadb

import (
	"context"
	"io"
	"os"
	"os/exec"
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

func nativeCommand(ctx context.Context, executable string, paths postgres.MySQLCredentialPaths, endpoint profiles.Endpoint, leaf string, flags []string) *exec.Cmd {
	// The paired clients load one private options file and use the exact TLS
	// leaf already accepted by Go, in addition to native CA and name checks.
	args := []string{
		"--defaults-file=" + paths.Options,
		"--protocol=TCP", "--host=" + strings.ToLower(strings.TrimSpace(endpoint.Host)), "--port=" + strconv.Itoa(endpoint.Port),
		"--ssl", "--ssl-ca=" + paths.Roots, "--ssl-verify-server-cert", "--ssl-fp=" + leaf,
		"--tls-version=TLSv1.2,TLSv1.3", "--default-character-set=utf8mb4", "--plugin-dir=" + paths.Empty,
	}
	command := exec.CommandContext(ctx, executable, append(args, flags...)...)
	command.Dir = paths.Empty
	command.Env = []string{
		"HOME=" + paths.Empty, "PATH=" + paths.Empty, "LC_ALL=C", "TMPDIR=" + paths.Empty,
		"OPENSSL_CONF=" + os.DevNull, "OPENSSL_MODULES=" + paths.Empty,
	}
	command.WaitDelay = reapDelay
	return command
}

type controlFrame struct {
	want   string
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

func newControlFrame(nonce string) *controlFrame {
	return &controlFrame{want: nonce, result: make(chan bool, 1)}
}

// The only permitted output before approval is the random marker. PUBLIC
// grant rows or any unrecognized output fail the gate without retaining text.
func (frame *controlFrame) Write(p []byte) (int, error) {
	for _, b := range p {
		if frame.done {
			break
		}
		switch {
		case frame.column < len(frame.want) && b == frame.want[frame.column]:
			frame.column++
		case frame.column == len(frame.want) && b == '\r':
			frame.column++
		default:
			frame.done = true
			frame.result <- frame.column >= len(frame.want) && b == '\n'
		}
	}
	return len(p), nil
}
