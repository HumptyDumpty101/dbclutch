package mongodb

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

var ErrUsed = errors.New("MongoDB backup has already been used or closed")

type Backup struct {
	source   archive.Source
	producer archive.Producer
	state    serverState
	catalog  [sha256.Size]byte
	pair     tooling.Pair
	endpoint profiles.Endpoint
	creds    *postgres.CredentialStore
	ctx      context.Context
	cancel   context.CancelFunc

	mu       sync.Mutex
	password string
	used     bool
}

// PrepareBackup checks the quiescent source, authorized catalog scope and native pair.
func PrepareBackup(ctx context.Context, bundleRoot string, credentials *postgres.CredentialStore, endpoint profiles.Endpoint, password string) (*Backup, error) {
	if credentials == nil {
		return nil, ErrCredentials
	}
	check, checked := context.WithTimeout(ctx, checkTimeout)
	defer checked()
	conn, err := connect(check, endpoint, password, "")
	if err != nil {
		return nil, err
	}
	defer conn.close()
	state, err := conn.inspectState(check)
	if err != nil {
		return nil, err
	}
	if err := conn.verifyGrants(check, false); err != nil {
		return nil, err
	}
	catalog, err := conn.sourceCatalog(check)
	if err != nil {
		return nil, err
	}
	pair, err := tooling.Resolve(check, bundleRoot, state.server)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Backup{
		source: archive.Source{
			Engine: string(state.server.Engine()), Vendor: string(state.server.Vendor()),
			Database: state.identity.Database, ServerVersion: state.server.Version(), FCV: state.server.FCV(),
		},
		producer: archive.Producer{
			BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
			RestoreVersion: pair.RestoreVersion(), FormatID: string(pair.Format()),
		},
		state: state, catalog: catalog, pair: pair, endpoint: conn.endpoint, creds: credentials,
		ctx: ctx, cancel: cancel, password: password,
	}, nil
}

func (backup *Backup) Source() archive.Source     { return backup.source }
func (backup *Backup) Producer() archive.Producer { return backup.producer }
func (backup *Backup) Identity() Identity         { return backup.state.identity }

// Close cancels an active dump and releases the retained password.
func (backup *Backup) Close() {
	if backup.cancel != nil {
		backup.cancel()
	}
	backup.mu.Lock()
	defer backup.mu.Unlock()
	backup.password = ""
	backup.used = true
}

// Produce takes one native logical dump while the operator pauses writes and DDL.
func (backup *Backup) Produce(ctx context.Context, dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	backup.mu.Lock()
	if backup.used || backup.cancel == nil {
		backup.mu.Unlock()
		return ErrUsed
	}
	backup.used = true
	password := backup.password
	backup.password = ""
	backup.mu.Unlock()

	defer backup.cancel()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(backup.ctx, cancel)
	defer stop()
	if err := backup.ctx.Err(); err != nil {
		return err
	}
	check, checked := context.WithTimeout(ctx, checkTimeout)
	defer checked()
	tool, err := backup.pair.DumpPath(check)
	if err != nil {
		return err
	}
	conn, err := connect(check, backup.endpoint, password, backup.state.leafDER)
	if err != nil {
		return err
	}
	defer conn.close()
	config, err := nativeConfig(conn.endpoint, password)
	if err != nil {
		return ErrCredentials
	}
	var operationErr error
	cleanupErr := backup.creds.WithMongoDBJob(config, conn.leafPEM(), func(paths postgres.MongoDBCredentialPaths) error {
		operationErr = backup.dump(check, ctx, conn, tool, paths, dst)
		return nil
	})
	if cleanupErr != nil {
		cleanupErr = ErrCredentials
	}
	return errors.Join(operationErr, cleanupErr)
}

func (backup *Backup) dump(check, ctx context.Context, conn *session, tool string, paths postgres.MongoDBCredentialPaths, dst io.Writer) error {
	fresh, err := conn.inspectState(check)
	if err != nil {
		return err
	}
	if fresh != backup.state {
		return ErrIdentity
	}
	if err := conn.verifyGrants(check, false); err != nil {
		return err
	}
	catalog, err := conn.sourceCatalog(check)
	if err != nil {
		return err
	}
	if catalog != backup.catalog {
		return ErrScope
	}
	if err := check.Err(); err != nil {
		return err
	}
	cmd := nativeCommand(ctx, tool, paths, dumpArgs(fresh.identity.Database))
	cmd.Stdout = dst
	if err := cmd.Run(); err != nil {
		return safeError(ctx, err, ErrDump)
	}
	return ctx.Err()
}
