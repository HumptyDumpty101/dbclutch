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
	StatusOK             Status = "ok"
	StatusInvalid        Status = "invalid"
	StatusNotFound       Status = "not_found"
	StatusBusy           Status = "busy"
	StatusProfileChanged Status = "profile_changed"
	StatusUnsupported    Status = "unsupported"
	StatusTools          Status = "tools_unavailable"
	StatusAuthentication Status = "authentication"
	StatusTLS            Status = "tls"
	StatusConnection     Status = "connection"
	StatusVisibility     Status = "visibility"
	StatusScope          Status = "scope"
	StatusSource         Status = "source"
	StatusDump           Status = "dump"
	StatusStorage        Status = "storage"
	StatusIntegrity      Status = "integrity"
	StatusLimit          Status = "limit"
	StatusCollision      Status = "collision"
	StatusRecovery       Status = "recovery_required"
	StatusInterrupted    Status = "interrupted"
	StatusTimeout        Status = "timeout"
	StatusCancelled      Status = "cancelled"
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

type BackupInput struct {
	ProfileID string `json:"profileId"`
	Revision  int    `json:"revision"`
	Password  string `json:"password"`
}

type Operation struct {
	ID           string `json:"id"`
	ProfileID    string `json:"profileId"`
	Phase        Phase  `json:"phase"`
	Sequence     uint64 `json:"sequence"`
	WrittenBytes int64  `json:"writtenBytes"`
	ArchiveID    string `json:"archiveId,omitempty"`
	Status       Status `json:"status"`
}

type OperationResult struct {
	Status    Status     `json:"status"`
	Operation *Operation `json:"operation,omitempty"`
}

type ArchiveListResult struct {
	Status   Status                    `json:"status"`
	Archives []profiles.ArchiveSummary `json:"archives"`
}

type preparedBackup interface {
	Source() archive.Source
	Producer() archive.Producer
	Identity() postgres.Identity
	Produce(context.Context, io.Writer) error
	Close()
}

type prepareBackup func(context.Context, string, profiles.Endpoint, string) (preparedBackup, error)

type Manager struct {
	owner       *os.File
	service     *Service
	credentials *postgres.CredentialStore
	close       sync.Once
	err         error
}

type Service struct {
	journal    *journal
	bundleRoot string
	prepare    prepareBackup
	now        func() time.Time
	newID      func() (uuid.UUID, error)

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
		prepare: func(ctx context.Context, root string, endpoint profiles.Endpoint, password string) (preparedBackup, error) {
			return postgres.PrepareBackup(ctx, root, credentials, endpoint, password)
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
	if !validID(input.ProfileID) || input.Revision < 1 || input.Revision > maxRevision ||
		input.Password == "" || len(input.Password) > maxPassword || !utf8.ValidString(input.Password) ||
		strings.ContainsAny(input.Password, "\x00\r\n") {
		return OperationResult{Status: StatusInvalid}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return OperationResult{Status: StatusStorage}
	}
	if ctx.Err() != nil {
		return OperationResult{Status: classify(ctx.Err())}
	}
	if s.current != nil {
		return OperationResult{Status: StatusBusy}
	}
	id, err := s.newID()
	if err != nil {
		return OperationResult{Status: StatusStorage}
	}
	// Wails ends the request after returning the operation ID. The manager
	// owns the operation cancellation and its parent request values are unused.
	work, cancel := context.WithTimeout(context.Background(), backupTimeout)
	current := &runningOperation{
		snapshot: Operation{ID: id.String(), ProfileID: input.ProfileID, Phase: PhaseQueued, Sequence: 1, Status: StatusOK},
		cancel:   cancel, done: make(chan struct{}),
	}
	s.current = current
	go s.run(work, current, input)
	return s.currentResult()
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
	if count := current.bytes.Load(); count != current.snapshot.WrittenBytes {
		current.snapshot.WrittenBytes = count
		current.snapshot.Sequence++
	}
	snapshot := current.snapshot
	return OperationResult{Status: StatusOK, Operation: &snapshot}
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
	status := classify(err)
	s.mu.Lock()
	// Cancel and terminal disposition use the same lock so cancellation
	// cannot move a completed operation back to a nonterminal phase.
	switch status {
	case StatusOK:
		op.snapshot.Phase = PhaseCompleted
		op.snapshot.ArchiveID = archiveID
	case StatusCancelled:
		op.snapshot.Phase = PhaseCancelled
	default:
		op.snapshot.Phase = PhaseFailed
	}
	op.snapshot.Status = status
	op.snapshot.Sequence++
	op.snapshot.WrittenBytes = op.bytes.Load()
	s.previous = &op.snapshot
	s.current = nil
	s.mu.Unlock()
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
	case errors.Is(err, postgres.ErrInput):
		return StatusInvalid
	case errors.Is(err, tooling.ErrUnsupported):
		return StatusUnsupported
	case errors.Is(err, tooling.ErrUnverified):
		return StatusTools
	case errors.Is(err, postgres.ErrAuthentication):
		return StatusAuthentication
	case errors.Is(err, postgres.ErrTLS):
		return StatusTLS
	case errors.Is(err, postgres.ErrConnection):
		return StatusConnection
	case errors.Is(err, postgres.ErrVisibility):
		return StatusVisibility
	case errors.Is(err, postgres.ErrScope):
		return StatusScope
	case errors.Is(err, postgres.ErrIdentity), errors.Is(err, postgres.ErrSnapshot):
		return StatusSource
	case errors.Is(err, postgres.ErrDump):
		return StatusDump
	case errors.Is(err, archive.ErrLimit):
		return StatusLimit
	case errors.Is(err, archive.ErrInvalid):
		return StatusIntegrity
	default:
		return StatusStorage
	}
}
