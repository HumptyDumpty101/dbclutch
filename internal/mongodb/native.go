package mongodb

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

const reapDelay = 2 * time.Second

func nativeConfig(endpoint profiles.Endpoint, password string) (string, error) {
	query := url.Values{
		"authMechanism":               {scram},
		"authSource":                  {endpoint.AuthDatabase},
		"directConnection":            {"true"},
		"retryWrites":                 {"false"},
		"serverSelectionTimeoutMS":    {strconv.FormatInt(checkTimeout.Milliseconds(), 10)},
		"connectTimeoutMS":            {strconv.FormatInt(checkTimeout.Milliseconds(), 10)},
		"tlsDisableOCSPEndpointCheck": {"true"},
	}
	connection := url.URL{
		Scheme: "mongodb", User: url.User(endpoint.Username),
		Host: net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port)),
		Path: "/", RawQuery: query.Encode(),
	}
	// JSON is accepted by the pinned tools' YAML parser. Keep the password
	// in the dedicated config scalar so it never enters the connection URI.
	config, err := json.Marshal(struct {
		URI      string `json:"uri"`
		Password string `json:"password"`
	}{connection.String(), password})
	return string(config), err
}

func nativeCommand(ctx context.Context, executable string, paths postgres.MongoDBCredentialPaths, flags []string) *exec.Cmd {
	args := []string{"--config=" + paths.Config, "--ssl", "--sslCAFile=" + paths.Leaf}
	command := exec.CommandContext(ctx, executable, append(args, flags...)...)
	command.Dir = paths.Empty
	command.Env = []string{"HOME=" + paths.Empty, "PATH=" + paths.Empty, "TMPDIR=" + paths.Empty, "LANG=C", "LC_ALL=C"}
	command.WaitDelay = reapDelay
	// The tools may include server text, object names or connection details in
	// diagnostics. Keep stderr discarded and set stdout only for dump data.
	return command
}

func runDump(ctx context.Context, command *exec.Cmd, dst io.Writer) error {
	if err := nativechild.Run(ctx, command, dst); err != nil {
		return safeError(ctx, err, ErrDump)
	}
	return ctx.Err()
}

func dumpArgs(database string) []string {
	return []string{"--db=" + database, "--archive", "--numParallelCollections=1"}
}

func restoreArgs(source, target string) []string {
	return []string{"--archive", "--nsInclude=" + source + ".*", "--nsFrom=" + source + ".*", "--nsTo=" + target + ".*",
		"--stopOnError", "--numParallelCollections=1", "--numInsertionWorkersPerCollection=1"}
}
