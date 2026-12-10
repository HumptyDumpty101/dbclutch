package backups

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
)

const restoreConfirmationTTL = 2 * time.Minute

const (
	PhaseCheckingTarget       Phase = "checking_target"
	PhaseAwaitingConfirmation Phase = "awaiting_confirmation"
	PhaseRestoring            Phase = "restoring"
)

const (
	StatusConfirmationRequired Status = "confirmation_required"
	StatusConfirmationExpired  Status = "confirmation_expired"
	StatusTargetChanged        Status = "target_changed"
	StatusTargetSource         Status = "target_source"
	StatusTargetOwner          Status = "target_owner"
	StatusTargetReadOnly       Status = "target_read_only"
	StatusTargetLocale         Status = "target_locale"
	StatusTargetNotEmpty       Status = "target_not_empty"
	StatusTargetBusy           Status = "target_busy"
	StatusTargetIdentity       Status = "target_identity"
	StatusSnapshotSpace        Status = "snapshot_space"
	StatusRestoreFailed        Status = "restore_failed"
	StatusRestoreRolledBack    Status = "restore_rolled_back"
	StatusRestoreUnknown       Status = "restore_unknown"
)

type RestoreOutcome string

const (
	RestoreNotStarted RestoreOutcome = "not_started"
	RestoreApplied    RestoreOutcome = "applied"
	RestoreRolledBack RestoreOutcome = "rolled_back"
	RestoreUnknown    RestoreOutcome = "unknown"
)

type RestoreInput struct {
	ArchiveID       string `json:"archiveId"`
	TargetProfileID string `json:"targetProfileId"`
	TargetRevision  int    `json:"targetRevision"`
	Password        string `json:"password"`
}

type RestoreConfirmation struct {
	OperationID     string `json:"operationId"`
	Token           string `json:"token"`
	TrustSource     bool   `json:"trustSource"`
	ExclusiveTarget bool   `json:"exclusiveTarget"`
}

type RestorePreview struct {
	Token               string `json:"token"`
	ExpiresAtUTC        string `json:"expiresAtUTC"`
	ArchiveID           string `json:"archiveId"`
	SourceDatabase      string `json:"sourceDatabase"`
	TargetProfileID     string `json:"targetProfileId"`
	TargetRevision      int    `json:"targetRevision"`
	TargetName          string `json:"targetName"`
	TargetHost          string `json:"targetHost"`
	TargetPort          int    `json:"targetPort"`
	TargetDatabase      string `json:"targetDatabase"`
	TargetServerVersion string `json:"targetServerVersion"`
}

type inspectRestoreTarget func(context.Context, string, postgres.RestoreRequest, string) (postgres.RestoreTarget, error)
type runNativeRestore func(context.Context, string, postgres.RestoreRequest, string, postgres.RestoreTarget, io.Reader) (postgres.RestoreOutcome, error)

// PrepareRestore queues verification of a completed backup and the selected saved target.
func (s *Service) PrepareRestore(ctx context.Context, input RestoreInput) OperationResult {
	if !validID(input.ArchiveID) || !validSelection(input.TargetProfileID, input.TargetRevision, input.Password) {
		return OperationResult{Status: StatusInvalid}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	work, current, status := s.beginOperation(ctx, input.TargetProfileID, KindRestore)
	if status != StatusOK {
		return OperationResult{Status: status}
	}
	current.snapshot.ArchiveID = input.ArchiveID
	current.confirmed = make(chan struct{})
	go s.runRestore(work, current, input)
	return s.currentResult()
}

// ConfirmRestore consumes the verified operation's expiring confirmation.
func (s *Service) ConfirmRestore(ctx context.Context, input RestoreConfirmation) OperationResult {
	if !validID(input.OperationID) || !validID(input.Token) {
		return OperationResult{Status: StatusInvalid}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return OperationResult{Status: classify(ctx.Err())}
	}
	op := s.current
	if op == nil || op.snapshot.ID != input.OperationID || op.snapshot.Phase != PhaseAwaitingConfirmation {
		if s.previous != nil && s.previous.ID == input.OperationID && s.previous.Status == StatusConfirmationExpired {
			return OperationResult{Status: StatusConfirmationExpired}
		}
		return OperationResult{Status: StatusConfirmationRequired}
	}
	if !time.Now().Before(op.expires) {
		return OperationResult{Status: StatusConfirmationExpired}
	}
	preview := op.snapshot.RestorePreview
	if s.closed || preview == nil || preview.Token != input.Token || !input.TrustSource || !input.ExclusiveTarget {
		return OperationResult{Status: StatusConfirmationRequired}
	}
	op.snapshot.RestorePreview = nil
	op.snapshot.Phase = PhaseRestoring
	op.snapshot.Sequence++
	close(op.confirmed)
	return s.currentResult()
}

func (s *Service) runRestore(ctx context.Context, op *runningOperation, input RestoreInput) {
	defer close(op.done)
	defer op.cancel()
	outcome, err := s.restore(ctx, op, input)
	switch outcome {
	case postgres.RestoreNotStarted:
		status := classifyRestore(err)
		if status == StatusOK {
			status = StatusRestoreFailed
		}
		s.finish(op, status, "", RestoreNotStarted, false)
	case postgres.RestoreApplied:
		s.finish(op, StatusOK, "", RestoreApplied, err != nil)
	case postgres.RestoreRolledBack:
		s.finish(op, StatusRestoreRolledBack, "", RestoreRolledBack, false)
	default:
		s.finish(op, StatusRestoreUnknown, "", RestoreUnknown, false)
	}
}

func (s *Service) restore(ctx context.Context, op *runningOperation, input RestoreInput) (_ postgres.RestoreOutcome, result error) {
	if err := s.phase(ctx, op, PhaseVerifying); err != nil {
		return postgres.RestoreNotStarted, err
	}
	entry, profile, err := s.restoreSelection(ctx, input)
	if err != nil {
		return postgres.RestoreNotStarted, err
	}
	s.mu.Lock()
	op.snapshot.RequiredBytes = entry.SizeBytes + restoreFreeSpaceReserve
	op.snapshot.Sequence++
	s.mu.Unlock()

	snapshot, err := s.snapshotArchive(ctx, entry)
	if err != nil {
		return postgres.RestoreNotStarted, err
	}
	defer func() { result = errors.Join(result, snapshot.Close()) }()
	if err := s.phase(ctx, op, PhaseCheckingTarget); err != nil {
		return postgres.RestoreNotStarted, err
	}
	request := postgres.RestoreRequest{
		Profile: profile, Manifest: snapshot.Manifest(),
		SourceIdentity: postgres.Identity{ClusterFingerprint: entry.ClusterFingerprint, DatabaseOID: entry.DatabaseOID},
	}
	target, err := s.inspectTarget(ctx, s.bundleRoot, request, input.Password)
	if err != nil {
		return postgres.RestoreNotStarted, err
	}
	if err := s.awaitConfirmation(ctx, op, request, target); err != nil {
		return postgres.RestoreNotStarted, err
	}

	catalogCtx, cancel := context.WithTimeout(ctx, catalogTimeout)
	currentEntry, err := s.journal.store.ReadyArchive(catalogCtx, entry.ID)
	if err != nil {
		cancel()
		return postgres.RestoreNotStarted, err
	}
	if currentEntry != entry {
		cancel()
		return postgres.RestoreNotStarted, archive.ErrInvalid
	}
	fresh, release, err := s.journal.store.PinProfile(catalogCtx, profile.ID, profile.Revision)
	cancel()
	if err != nil {
		return postgres.RestoreNotStarted, err
	}
	defer release()
	if fresh != profile {
		return postgres.RestoreNotStarted, postgres.ErrTargetChanged
	}
	request.Profile = fresh

	payload, err := snapshot.OpenPayload(ctx)
	if err != nil {
		return postgres.RestoreNotStarted, err
	}
	defer func() { result = errors.Join(result, payload.Close()) }()
	if err := ctx.Err(); err != nil {
		return postgres.RestoreNotStarted, err
	}
	return s.restoreNative(ctx, s.bundleRoot, request, input.Password, target, restoreReader{payload, &op.bytes})
}

type restoreReader struct {
	io.Reader
	bytes *atomic.Int64
}

func (r restoreReader) Read(dst []byte) (int, error) {
	n, err := r.Reader.Read(dst)
	r.bytes.Add(int64(n))
	return n, err
}

func (s *Service) restoreSelection(ctx context.Context, input RestoreInput) (profiles.RestoreArchive, profiles.Profile, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()
	entry, err := s.journal.store.ReadyArchive(ctx, input.ArchiveID)
	if err != nil {
		return profiles.RestoreArchive{}, profiles.Profile{}, err
	}
	if !validID(entry.ProfileID) || !validArchiveName(entry.ID, entry.CreatedAtUTC, entry.Basename) || entry.SizeBytes <= 0 {
		return profiles.RestoreArchive{}, profiles.Profile{}, archive.ErrInvalid
	}
	if entry.SizeBytes > archiveSize {
		return profiles.RestoreArchive{}, profiles.Profile{}, archive.ErrLimit
	}
	if entry.ProfileID == input.TargetProfileID {
		return profiles.RestoreArchive{}, profiles.Profile{}, postgres.ErrTargetSource
	}
	profile, err := s.journal.store.BackupProfile(ctx, input.TargetProfileID, input.TargetRevision)
	return entry, profile, err
}

func (s *Service) snapshotArchive(ctx context.Context, entry profiles.RestoreArchive) (_ *restoreSnapshot, result error) {
	source, err := openRestoreArchive(s.journal.archives, entry.ProfileID, entry.Basename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, errUnsafeFile) {
			return nil, errors.Join(archive.ErrInvalid, err)
		}
		return nil, err
	}
	snapshot, verifyErr := prepareRestoreSnapshot(ctx, s.journal.root, source, restoreSnapshotEntry{
		ArchiveID: entry.ID, SourceProfileID: entry.ProfileID, SizeBytes: entry.SizeBytes, SHA256: entry.SHA256,
	})
	if err := errors.Join(verifyErr, source.Close()); err != nil {
		if snapshot != nil {
			err = errors.Join(err, snapshot.Close())
		}
		return nil, err
	}
	if snapshot.Manifest().CreatedAtUTC.Format(catalogTime) != entry.CreatedAtUTC {
		return nil, errors.Join(archive.ErrInvalid, snapshot.Close())
	}
	return snapshot, nil
}

func (s *Service) awaitConfirmation(ctx context.Context, op *runningOperation, request postgres.RestoreRequest, target postgres.RestoreTarget) error {
	token, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	profile := request.Profile
	endpoint := profile.Details.Endpoint
	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	expiry := time.Now().Add(s.confirmationTTL)
	op.expires = expiry
	op.snapshot.RestorePreview = &RestorePreview{
		Token: token.String(), ExpiresAtUTC: expiry.UTC().Format(time.RFC3339Nano), ArchiveID: request.Manifest.ArchiveID,
		SourceDatabase: request.Manifest.Source.Database, TargetProfileID: profile.ID, TargetRevision: profile.Revision,
		TargetName: profile.Details.Name, TargetHost: endpoint.Host, TargetPort: endpoint.Port,
		TargetDatabase: endpoint.Database, TargetServerVersion: target.ServerVersion(),
	}
	op.snapshot.Phase = PhaseAwaitingConfirmation
	op.snapshot.Sequence++
	s.mu.Unlock()

	timer := time.NewTimer(time.Until(expiry))
	defer timer.Stop()
	select {
	case <-op.confirmed:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		// If both channels are ready, a confirmation accepted under the lock
		// before the deadline must still win.
		s.mu.Lock()
		defer s.mu.Unlock()
		select {
		case <-op.confirmed:
			return ctx.Err()
		default:
			if err := ctx.Err(); err != nil {
				return err
			}
			return statusError(StatusConfirmationExpired)
		}
	}
}

func classifyRestore(err error) Status {
	switch {
	case errors.Is(err, profiles.ErrArchiveNotReady):
		return StatusNotFound
	case errors.Is(err, postgres.ErrRestoreInput):
		return StatusInvalid
	case errors.Is(err, postgres.ErrTargetAuthentication):
		return StatusAuthentication
	case errors.Is(err, postgres.ErrTargetTLS):
		return StatusTLS
	case errors.Is(err, postgres.ErrTargetConnection):
		return StatusConnection
	case errors.Is(err, postgres.ErrTargetVisibility):
		return StatusVisibility
	case errors.Is(err, postgres.ErrTargetIdentity):
		return StatusTargetIdentity
	case errors.Is(err, postgres.ErrTargetSource):
		return StatusTargetSource
	case errors.Is(err, postgres.ErrTargetOwner):
		return StatusTargetOwner
	case errors.Is(err, postgres.ErrTargetReadOnly):
		return StatusTargetReadOnly
	case errors.Is(err, postgres.ErrTargetLocale):
		return StatusTargetLocale
	case errors.Is(err, postgres.ErrTargetNotEmpty):
		return StatusTargetNotEmpty
	case errors.Is(err, postgres.ErrTargetBusy):
		return StatusTargetBusy
	case errors.Is(err, postgres.ErrTargetChanged):
		return StatusTargetChanged
	case errors.Is(err, errRestoreSnapshotUnsupported):
		return StatusUnsupported
	case errors.Is(err, errRestoreSnapshotSpace), errors.Is(err, syscall.ENOSPC):
		return StatusSnapshotSpace
	case errors.Is(err, postgres.ErrRestoreReplay):
		return StatusIntegrity
	case errors.Is(err, postgres.ErrRestoreNative):
		return StatusRestoreFailed
	default:
		return classify(err)
	}
}
