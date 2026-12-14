package postgres

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

const reapDelay = 2 * time.Second

func vettedNetwork(conn net.Conn, endpoint profiles.Endpoint) (string, []byte, error) {
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || remote.Port != endpoint.Port || remote.Zone != "" {
		return "", nil, ErrIdentity
	}
	address, ok := netip.AddrFromSlice(remote.IP)
	if !ok || address.IsUnspecified() || address.IsMulticast() {
		return "", nil, ErrIdentity
	}
	address = address.Unmap()
	if requested, err := netip.ParseAddr(endpoint.Host); err == nil && requested.Unmap() != address {
		return "", nil, ErrIdentity
	}
	if endpoint.TLSMode == profiles.TLSLocalOnly {
		if !address.IsLoopback() {
			return "", nil, ErrIdentity
		}
		return address.String(), nil, nil
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return "", nil, ErrTLS
	}
	roots, err := verifiedRoots(tlsConn.ConnectionState())
	if err != nil {
		return "", nil, err
	}
	return address.String(), roots, nil
}

func verifiedRoots(state tls.ConnectionState) ([]byte, error) {
	var roots []byte
	seen := make(map[string]struct{})
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		anchor := chain[len(chain)-1]
		if _, exists := seen[string(anchor.Raw)]; exists {
			continue
		}
		seen[string(anchor.Raw)] = struct{}{}
		roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor.Raw})...)
	}
	if !state.HandshakeComplete || len(roots) == 0 {
		return nil, ErrTLS
	}
	// The bundled OpenSSL has its own trust paths. Carry forward the roots
	// that Go actually verified while libpq independently verifies hostname.
	return roots, nil
}

func passfilePassword(password string) bool {
	// libpq's passfile grammar represents one entry per physical line.
	return !strings.ContainsAny(password, "\r\n")
}

func passfileEntry(endpoint profiles.Endpoint, password string) string {
	escape := strings.NewReplacer(`\`, `\\`, ":", `\:`)
	return strings.Join([]string{
		escape.Replace(endpoint.Host), strconv.Itoa(endpoint.Port),
		escape.Replace(endpoint.Database), escape.Replace(endpoint.Username),
		escape.Replace(password),
	}, ":") + "\n"
}

func (backup *Backup) dump(ctx context.Context, dst io.Writer) error {
	tool, err := backup.pair.DumpPath(ctx)
	if err != nil {
		return err
	}
	entry := passfileEntry(backup.endpoint, backup.password)
	backup.password = ""
	return backup.creds.withJob(entry, backup.roots, func(dir string) error {
		command := exec.CommandContext(ctx, tool, dumpArgs(backup.endpoint.Database, backup.snapshot)...)
		command.Env = dumpEnv(dir, backup.endpoint, backup.address)
		command.Dir = dir
		return streamChild(ctx, command, dst)
	})
}

func dumpArgs(database, snapshot string) []string {
	return []string{
		"--format=custom", "--compress=none", "--no-password",
		"--no-privileges", "--lock-wait-timeout=8s",
		"--snapshot=" + snapshot, "--dbname=" + database,
	}
}

func dumpEnv(dir string, endpoint profiles.Endpoint, address string) []string {
	env := []string{
		"HOME=" + dir, "LC_ALL=C", "PATH=",
		"PGHOST=" + endpoint.Host, "PGHOSTADDR=" + address,
		"PGPORT=" + strconv.Itoa(endpoint.Port), "PGUSER=" + endpoint.Username,
		"PGAPPNAME=dbclutch", "PGPASSFILE=" + filepath.Join(dir, passfileName),
		"PGCONNECT_TIMEOUT=8", "PGGSSENCMODE=disable", "PGSSLCERTMODE=disable",
		"PGREQUIREAUTH=scram-sha-256,md5,password",
	}
	if endpoint.TLSMode == profiles.TLSVerifyFull {
		return append(env, "PGSSLMODE=verify-full", "PGSSLMINPROTOCOLVERSION=TLSv1.2",
			"PGSSLROOTCERT="+filepath.Join(dir, rootsName))
	}
	return append(env, "PGSSLMODE=disable")
}

func streamChild(ctx context.Context, command *exec.Cmd, dst io.Writer) error {
	command.WaitDelay = reapDelay
	configureChild(command)
	child, err := nativechild.Prepare(command)
	if err != nil {
		return ErrDump
	}
	defer child.Close()
	// Nil stdin and stderr connect to the null device. Never pass raw tool
	// diagnostics, which can include connection details or restored content.
	stdout, err := command.StdoutPipe()
	if err != nil {
		return ErrDump
	}
	if err := child.Start(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrDump
	}
	// Closing the read end interrupts a read even if a child still holds
	// the write end. The archive destination releases blocked writes on cancellation.
	stop := context.AfterFunc(ctx, func() {
		_ = stdout.Close() // Cancellation owns the copy outcome.
	})
	defer stop()
	_, copyErr := io.Copy(dst, stdout)
	if copyErr != nil {
		// A stop can race with root exit. The copy failure already makes the
		// dump fail, so the stop request is best effort and the exact-root
		// wait still runs below.
		_ = child.Cancel()
	}
	waitErr := child.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if copyErr != nil || waitErr != nil {
		return ErrDump
	}
	return nil
}
