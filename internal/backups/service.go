package backups

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/mariadb"
	"github.com/HumptyDumpty101/dbclutch/internal/mongodb"
	"github.com/HumptyDumpty101/dbclutch/internal/mysql"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/google/uuid"
)

const (
	catalogTimeout = 5 * time.Second
	backupTimeout  = 24 * time.Hour
	maxPassword    = 4096
	maxRevision    = 1<<31 - 1
)

type Status string

const (
	StatusOK                 Status = "ok"
	StatusInvalid            Status = "invalid"
	StatusNotFound           Status = "not_found"
	StatusBusy               Status = "busy"
	StatusProfileChanged     Status = "profile_changed"
	StatusUnsupported        Status = "unsupported"
	StatusTools              Status = "tools_unavailable"
	StatusAuthentication     Status = "authentication"
	StatusTLS                Status = "tls"
	StatusConnection         Status = "connection"
	StatusVisibility         Status = "visibility"
	StatusDDLPauseRequired   Status = "ddl_pause_required"
	StatusQuiescenceRequired Status = "quiescence_required"
	StatusScope              Status = "scope"
	StatusSource             Status = "source"
	StatusDump               Status = "dump"
	StatusStorage            Status = "storage"
	StatusIntegrity          Status = "integrity"
	StatusLimit              Status = "limit"
	StatusCollision          Status = "collision"
	StatusRecovery           Status = "recovery_required"
	StatusInterrupted        Status = "interrupted"
	StatusTimeout            Status = "timeout"
	StatusCancelled          Status = "cancelled"
)

type Phase string

const (
	PhaseQueued      Phase = "queued"
	PhaseDiscovering Phase = "discovering"
	PhaseWriting     Phase = "writing"
	PhaseVerifying   Phase = "verifying"
	PhasePublishing  Phase = "publishing"
	PhaseCancelling  Phase = "cancelling"
	PhaseCompleted   Phase = "completed"
	PhaseFailed      Phase = "failed"
	PhaseCancelled   Phase = "cancelled"
)

type OperationKind string

const (
	KindBackup  OperationKind = "backup"
	KindRestore OperationKind = "restore"
)

type BackupInput struct {
	ProfileID           string `json:"profileId"`
	Revision            int    `json:"revision"`
	Password            string `json:"password"`
	DDLPauseConfirmed   bool   `json:"ddlPauseConfirmed"`
	QuiescenceConfirmed bool   `json:"quiescenceConfirmed"`
}

type Operation struct {
	ID             string          `json:"id"`
	ProfileID      string          `json:"profileId"`
	Kind           OperationKind   `json:"kind"`
	Phase          Phase           `json:"phase"`
	Sequence       uint64          `json:"sequence"`
	WrittenBytes   int64           `json:"writtenBytes"`
	RestoredBytes  int64           `json:"restoredBytes"`
	RequiredBytes  int64           `json:"requiredBytes"`
	ArchiveID      string          `json:"archiveId,omitempty"`
	Status         Status          `json:"status"`
	RestorePreview *RestorePreview `json:"restorePreview,omitempty"`
	RestoreOutcome RestoreOutcome  `json:"restoreOutcome,omitempty"`
	CleanupWarning bool            `json:"cleanupWarning,omitempty"`
}

type OperationResult struct {
	Status    Status     `json:"status"`
	Operation *Operation `json:"operation,omitempty"`
}

type ArchiveListResult struct {
	Status   Status                    `json:"status"`
	Archives []profiles.ArchiveSummary `json:"archives"`
}

type backupStream interface {
	Source() archive.Source
	Producer() archive.Producer
	Produce(context.Context, io.Writer) error
	Close()
}

type preparedBackup interface {
	backupStream
	Identity() postgres.Identity
}

type preparedMySQLBackup interface {
	backupStream
	Identity() mysql.Identity
}

type preparedMariaDBBackup interface {
	backupStream
	Identity() mariadb.Identity
}

type preparedMongoDBBackup interface {
	backupStream
	Identity() mongodb.Identity
}

type prepareBackup func(context.Context, string, profiles.Endpoint, string) (preparedBackup, error)
type prepareMySQLBackup func(context.Context, string, profiles.Endpoint, string) (preparedMySQLBackup, error)
type prepareMariaDBBackup func(context.Context, string, profiles.Endpoint, string) (preparedMariaDBBackup, error)
type prepareMongoDBBackup func(context.Context, string, profiles.Endpoint, string) (preparedMongoDBBackup, error)

type Manager struct {
	owner       *os.File
	service     *Service
	credentials *postgres.CredentialStore
	close       sync.Once
	err         error
}

type Service struct {
	journal         *journal
	bundleRoot      string
	prepare         prepareBackup
	prepareMySQL    prepareMySQLBackup
	prepareMariaDB  prepareMariaDBBackup
	prepareMongoDB  prepareMongoDBBackup
	inspectTarget   inspectRestoreTarget
	inspectMySQL    inspectMySQLTarget
	inspectMariaDB  inspectMariaDBTarget
	inspectMongoDB  inspectMongoDBTarget
	restoreNative   runNativeRestore
	restoreMySQL    runMySQLRestore
	restoreMariaDB  runMariaDBRestore
	restoreMongoDB  runMongoDBRestore
	confirmationTTL time.Duration
	now             func() time.Time
	newID           func() (uuid.UUID, error)

	mu       sync.Mutex
	current  *runningOperation
	previous *Operation
	closed   bool
}

type runningOperation struct {
	snapshot Operation
	cancel   context.CancelFunc
	done     chan struct{}
	bytes    atomic.Int64

	confirmed chan struct{}
	expires   time.Time
}

// Open takes exclusive ownership of the data root before recovering the journal.
func Open(ctx context.Context, store *profiles.Store, dataRoot, bundleRoot string) (*Manager, error) {
	root, err := openDataRoot(dataRoot)
	if err != nil {
		return nil, err
	}
	owner, err := takeOwnership(root)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	credentials, err := postgres.OpenCredentialStore(root)
	if err != nil {
		return nil, errors.Join(err, root.Close(), owner.Close())
	}
	archives, err := openPrivateDir(root, archivesDir, true)
	if err != nil {
		return nil, errors.Join(err, credentials.Close(), root.Close(), owner.Close())
	}
	j := &journal{store: store, root: root, archives: archives, sync: syncDir}
	if err := j.recover(ctx); err != nil {
		return nil, errors.Join(err, credentials.Close(), archives.Close(), root.Close(), owner.Close())
	}
	service := &Service{
		journal: j, bundleRoot: bundleRoot, now: time.Now, newID: uuid.NewRandom,
		confirmationTTL: restoreConfirmationTTL,
		inspectTarget:   postgres.InspectRestoreTarget,
		inspectMySQL:    mysql.InspectRestoreTarget,
		inspectMariaDB:  mariadb.InspectRestoreTarget,
		inspectMongoDB:  mongodb.InspectRestoreTarget,
		restoreNative: func(ctx context.Context, root string, request postgres.RestoreRequest, password string,
			target postgres.RestoreTarget, payload io.Reader) (postgres.RestoreOutcome, error) {
			return postgres.Restore(ctx, root, credentials, request, password, target, payload)
		},
		restoreMySQL: func(ctx context.Context, root string, request mysql.RestoreRequest, password string,
			target mysql.RestoreTarget, payload io.Reader) (mysql.RestoreOutcome, error) {
			return mysql.Restore(ctx, root, credentials, request, password, target, payload)
		},
		restoreMariaDB: func(ctx context.Context, root string, request mariadb.RestoreRequest, password string,
			target mariadb.RestoreTarget, payload io.Reader) (mariadb.RestoreOutcome, error) {
			return mariadb.Restore(ctx, root, credentials, request, password, target, payload)
		},
		restoreMongoDB: func(ctx context.Context, root string, request mongodb.RestoreRequest, password string,
			target mongodb.RestoreTarget, payload io.Reader) (mongodb.RestoreOutcome, error) {
			return mongodb.Restore(ctx, root, credentials, request, password, target, payload)
		},
		prepare: func(ctx context.Context, root string, endpoint profiles.Endpoint, password string) (preparedBackup, error) {
			return postgres.PrepareBackup(ctx, root, credentials, endpoint, password)
		},
		prepareMySQL: func(ctx context.Context, root string, endpoint profiles.Endpoint, password string) (preparedMySQLBackup, error) {
			return mysql.PrepareBackup(ctx, root, credentials, endpoint, password)
		},
		prepareMariaDB: func(ctx context.Context, root string, endpoint profiles.Endpoint, password string) (preparedMariaDBBackup, error) {
			return mariadb.PrepareBackup(ctx, root, credentials, endpoint, password)
		},
		prepareMongoDB: func(ctx context.Context, root string, endpoint profiles.Endpoint, password string) (preparedMongoDBBackup, error) {
			return mongodb.PrepareBackup(ctx, root, credentials, endpoint, password)
		},
	}
	return &Manager{owner: owner, credentials: credentials, service: service}, nil
}

// Service returns the typed bindings for an open manager.
func (m *Manager) Service() *Service { return m.service }

// Close stops active work before releasing exclusive ownership of the data root.
func (m *Manager) Close() error {
	m.close.Do(func() {
		s := m.service
		s.mu.Lock()
		s.closed = true
		current := s.current
		if current != nil {
			current.cancel()
			current.snapshot.RestorePreview = nil
		}
		s.mu.Unlock()
		if current != nil {
			<-current.done
		}
		m.err = errors.Join(m.credentials.Close(), s.journal.archives.Close(), s.journal.root.Close(), m.owner.Close())
	})
	return m.err
}

// StartBackup queues a single operation tied to the selected profile revision.
func (s *Service) StartBackup(ctx context.Context, input BackupInput) OperationResult {
	if !validSelection(input.ProfileID, input.Revision, input.Password) {
		return OperationResult{Status: StatusInvalid}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	work, current, status := s.beginOperation(ctx, input.ProfileID, KindBackup)
	if status != StatusOK {
		return OperationResult{Status: status}
	}
	go s.run(work, current, input)
	return s.currentResult()
}

func (s *Service) beginOperation(ctx context.Context, profileID string, kind OperationKind) (context.Context, *runningOperation, Status) {
	if s.closed {
		return nil, nil, StatusStorage
	}
	if ctx.Err() != nil {
		return nil, nil, classify(ctx.Err())
	}
	if s.current != nil {
		return nil, nil, StatusBusy
	}
	id, err := s.newID()
	if err != nil {
		return nil, nil, StatusStorage
	}
	// Wails ends the request after returning the operation ID. The manager
	// owns the operation cancellation and its parent request values are unused.
	work, cancel := context.WithTimeout(context.Background(), backupTimeout)
	current := &runningOperation{
		snapshot: Operation{ID: id.String(), ProfileID: profileID, Kind: kind, Phase: PhaseQueued, Sequence: 1, Status: StatusOK},
		cancel:   cancel, done: make(chan struct{}),
	}
	s.current = current
	return work, current, StatusOK
}

// GetOperation returns the latest snapshot for the current or most recent operation.
func (s *Service) GetOperation(ctx context.Context, id string) OperationResult {
	if err := ctx.Err(); err != nil {
		return OperationResult{Status: classify(err)}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findOperation(id)
}

// CancelOperation requests cancellation until the publishing boundary.
func (s *Service) CancelOperation(ctx context.Context, id string) OperationResult {
	if err := ctx.Err(); err != nil {
		return OperationResult{Status: classify(err)}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current
	if current != nil && current.snapshot.ID == id && current.snapshot.Phase != PhasePublishing &&
		current.snapshot.Phase != PhaseCancelling {
		current.cancel()
		current.snapshot.RestorePreview = nil
		current.snapshot.Phase = PhaseCancelling
		current.snapshot.Sequence++
	}
	return s.findOperation(id)
}

// ListArchives returns cataloged backup summaries for a saved profile.
func (s *Service) ListArchives(ctx context.Context, profileID string) ArchiveListResult {
	result := ArchiveListResult{Status: StatusInvalid, Archives: []profiles.ArchiveSummary{}}
	if !validID(profileID) {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()
	items, err := s.journal.store.ListReadyArchives(ctx, profileID)
	if err != nil {
		result.Status = classify(err)
		return result
	}
	for _, item := range items {
		if !validArchiveName(item.ID, item.CreatedAtUTC, item.FileName) {
			result.Status = StatusIntegrity
			return result
		}
	}
	return ArchiveListResult{Status: StatusOK, Archives: items}
}

func (s *Service) findOperation(id string) OperationResult {
	switch {
	case s.current != nil && s.current.snapshot.ID == id:
		return s.currentResult()
	case s.previous != nil && s.previous.ID == id:
		snapshot := *s.previous
		return OperationResult{Status: StatusOK, Operation: &snapshot}
	case !validID(id):
		return OperationResult{Status: StatusInvalid}
	default:
		return OperationResult{Status: StatusNotFound}
	}
}

func (s *Service) currentResult() OperationResult {
	current := s.current
	current.refreshBytes()
	snapshot := current.snapshot
	if snapshot.RestorePreview != nil {
		preview := *snapshot.RestorePreview
		snapshot.RestorePreview = &preview
	}
	return OperationResult{Status: StatusOK, Operation: &snapshot}
}

func (op *runningOperation) refreshBytes() {
	total := &op.snapshot.WrittenBytes
	if op.snapshot.Kind == KindRestore {
		total = &op.snapshot.RestoredBytes
	}
	if count := op.bytes.Load(); count != *total {
		*total = count
		op.snapshot.Sequence++
	}
}

func (s *Service) phase(ctx context.Context, op *runningOperation, phase Phase) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	op.snapshot.Phase = phase
	op.snapshot.Sequence++
	return nil
}

func (s *Service) run(ctx context.Context, op *runningOperation, input BackupInput) {
	defer close(op.done)
	defer op.cancel()
	archiveID, err := s.backup(ctx, op, input)
	s.finish(op, classify(err), archiveID, "", false)
}

func (s *Service) finish(op *runningOperation, status Status, archiveID string, outcome RestoreOutcome, cleanupWarning bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Cancel and terminal disposition use the same lock so cancellation
	// cannot move a completed operation back to a nonterminal phase.
	switch status {
	case StatusOK:
		op.snapshot.Phase = PhaseCompleted
		if archiveID != "" {
			op.snapshot.ArchiveID = archiveID
		}
	case StatusCancelled:
		op.snapshot.Phase = PhaseCancelled
	default:
		op.snapshot.Phase = PhaseFailed
	}
	op.snapshot.Status = status
	op.snapshot.RestoreOutcome = outcome
	op.snapshot.RestorePreview = nil
	op.snapshot.CleanupWarning = cleanupWarning
	op.refreshBytes()
	op.snapshot.Sequence++
	s.previous = &op.snapshot
	s.current = nil
}

func validSelection(id string, revision int, password string) bool {
	return validID(id) && revision >= 1 && revision <= maxRevision && password != "" &&
		len(password) <= maxPassword && utf8.ValidString(password) && !strings.ContainsAny(password, "\x00\r\n")
}

func validID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

type statusError Status

func (err statusError) Error() string { return string(err) }

func classify(err error) Status {
	var status statusError
	switch {
	case err == nil:
		return StatusOK
	case errors.As(err, &status):
		return Status(status)
	case errors.Is(err, context.Canceled):
		return StatusCancelled
	case errors.Is(err, context.DeadlineExceeded):
		return StatusTimeout
	case errors.Is(err, profiles.ErrProfileChanged):
		return StatusProfileChanged
	case errors.Is(err, postgres.ErrInput), errors.Is(err, mysql.ErrInput), errors.Is(err, mariadb.ErrInput), errors.Is(err, mongodb.ErrInput):
		return StatusInvalid
	case errors.Is(err, tooling.ErrUnsupported):
		return StatusUnsupported
	case errors.Is(err, tooling.ErrUnverified):
		return StatusTools
	case errors.Is(err, postgres.ErrAuthentication), errors.Is(err, mysql.ErrAuthentication), errors.Is(err, mariadb.ErrAuthentication), errors.Is(err, mongodb.ErrAuthentication):
		return StatusAuthentication
	case errors.Is(err, postgres.ErrTLS), errors.Is(err, mysql.ErrTLS), errors.Is(err, mariadb.ErrTLS), errors.Is(err, mongodb.ErrTLS):
		return StatusTLS
	case errors.Is(err, postgres.ErrConnection), errors.Is(err, mysql.ErrConnection), errors.Is(err, mariadb.ErrConnection), errors.Is(err, mongodb.ErrConnection):
		return StatusConnection
	case errors.Is(err, postgres.ErrVisibility), errors.Is(err, mysql.ErrVisibility), errors.Is(err, mariadb.ErrVisibility), errors.Is(err, mongodb.ErrVisibility):
		return StatusVisibility
	case errors.Is(err, postgres.ErrScope), errors.Is(err, mysql.ErrScope), errors.Is(err, mariadb.ErrScope), errors.Is(err, mongodb.ErrScope):
		return StatusScope
	case errors.Is(err, postgres.ErrIdentity), errors.Is(err, postgres.ErrSnapshot), errors.Is(err, mysql.ErrIdentity), errors.Is(err, mariadb.ErrIdentity), errors.Is(err, mongodb.ErrIdentity):
		return StatusSource
	case errors.Is(err, postgres.ErrDump), errors.Is(err, mysql.ErrDump), errors.Is(err, mariadb.ErrDump), errors.Is(err, mongodb.ErrDump):
		return StatusDump
	case errors.Is(err, archive.ErrLimit):
		return StatusLimit
	case errors.Is(err, archive.ErrInvalid):
		return StatusIntegrity
	default:
		return StatusStorage
	}
}
