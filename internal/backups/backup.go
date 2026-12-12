package backups

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

func (s *Service) backup(ctx context.Context, op *runningOperation, input BackupInput) (string, error) {
	if err := s.phase(ctx, op, PhaseDiscovering); err != nil {
		return "", err
	}
	profile, err := s.loadProfile(ctx, input)
	if err != nil {
		return "", err
	}
	prepared, identity, err := s.prepareSource(ctx, profile, input)
	input.Password = ""
	if err != nil {
		return "", err
	}
	defer prepared.Close()
	source := prepared.Source()
	if source.Engine != string(identity.Engine) || source.Vendor != string(identity.Vendor) {
		return "", archive.ErrInvalid
	}
	if profile.Engine == profiles.EngineMongoDB && source.Database != identity.SourceDatabase {
		return "", archive.ErrInvalid
	}
	if err := s.phase(ctx, op, PhaseWriting); err != nil {
		return "", err
	}
	id := op.snapshot.ID
	createdAt := s.now().UTC()
	basename, err := archive.Basename(profile.Details.Name, createdAt, id)
	if err != nil {
		return "", err
	}
	entry := profiles.ArchiveRecovery{
		ID: id, ProfileID: profile.ID, Basename: basename, PartialName: partialName(id),
		CreatedAtUTC: createdAt.Format(catalogTime), State: profiles.ArchiveWriting,
	}
	dir, err := openPrivateDir(s.journal.archives, entry.ProfileID, true)
	if err != nil {
		return "", err
	}
	// All file work and syncs complete before the directory handle is released.
	defer dir.Close()
	if err := s.reserve(ctx, profile, entry, identity); err != nil {
		return "", err
	}
	metadata := archive.Metadata{
		ArchiveID: id, SourceProfileID: profile.ID, CreatedAtUTC: createdAt,
		Source: source, Producer: prepared.Producer(),
	}
	if err := s.write(ctx, dir, entry, metadata, prepared.Produce, op); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Service) prepareSource(ctx context.Context, profile profiles.Profile, input BackupInput) (backupStream, profiles.ArchiveIdentity, error) {
	identity := profiles.ArchiveIdentity{Engine: profile.Engine, Vendor: profile.Vendor}
	switch {
	case profile.Engine == profiles.EnginePostgreSQL && profile.Vendor == profiles.VendorPostgreSQL:
		prepared, err := s.prepare(ctx, s.bundleRoot, profile.Details.Endpoint, input.Password)
		if err != nil {
			return nil, identity, err
		}
		origin := prepared.Identity()
		identity.ClusterFingerprint, identity.DatabaseOID = origin.ClusterFingerprint, origin.DatabaseOID
		return prepared, identity, nil
	case profile.Engine == profiles.EngineMySQL && profile.Vendor == profiles.VendorOracle:
		if !input.DDLPauseConfirmed {
			return nil, identity, statusError(StatusDDLPauseRequired)
		}
		prepared, err := s.prepareMySQL(ctx, s.bundleRoot, profile.Details.Endpoint, input.Password)
		if err != nil {
			return nil, identity, err
		}
		origin := prepared.Identity()
		identity.ServerFingerprint, identity.LowerCaseTableNames = origin.ServerFingerprint, origin.LowerCaseTableNames
		return prepared, identity, nil
	case profile.Engine == profiles.EngineMariaDB && profile.Vendor == profiles.VendorMariaDB:
		if !input.DDLPauseConfirmed {
			return nil, identity, statusError(StatusDDLPauseRequired)
		}
		prepared, err := s.prepareMariaDB(ctx, s.bundleRoot, profile.Details.Endpoint, input.Password)
		if err != nil {
			return nil, identity, err
		}
		origin := prepared.Identity()
		identity.ServerFingerprint, identity.LowerCaseTableNames = origin.ServerFingerprint, origin.LowerCaseTableNames
		return prepared, identity, nil
	case profile.Engine == profiles.EngineMongoDB && profile.Vendor == profiles.VendorMongoDB:
		if !input.QuiescenceConfirmed {
			return nil, identity, statusError(StatusQuiescenceRequired)
		}
		prepared, err := s.prepareMongoDB(ctx, s.bundleRoot, profile.Details.Endpoint, input.Password)
		if err != nil {
			return nil, identity, err
		}
		origin := prepared.Identity()
		identity.ServerFingerprint, identity.SourceDatabase = origin.ServerFingerprint, origin.Database
		return prepared, identity, nil
	default:
		return nil, identity, tooling.ErrUnsupported
	}
}

func (s *Service) loadProfile(ctx context.Context, input BackupInput) (profiles.Profile, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()
	return s.journal.store.BackupProfile(ctx, input.ProfileID, input.Revision)
}

func (s *Service) reserve(ctx context.Context, profile profiles.Profile, entry profiles.ArchiveRecovery, identity profiles.ArchiveIdentity) error {
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()
	return s.journal.store.ReserveArchive(ctx, profiles.ArchiveReservation{
		ID: entry.ID, ProfileID: entry.ProfileID, ProfileRevision: profile.Revision,
		Basename: entry.Basename, PartialName: entry.PartialName, CreatedAtUTC: entry.CreatedAtUTC,
		ArchiveIdentity: identity,
	})
}

func (s *Service) write(
	ctx context.Context, dir *os.Root, entry profiles.ArchiveRecovery, metadata archive.Metadata,
	produce func(context.Context, io.Writer) error, op *runningOperation,
) (outcome error) {
	j := s.journal
	// After attempting the staged commit, a catalog error can leave either
	// journal state. Recovery resolves it using the expected bytes if staged.
	staging := false
	defer func() {
		if staging {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), catalogTimeout)
		defer cancel()
		if err := j.failAndClean(cleanup, dir, entry, classify(outcome)); err != nil {
			// Preserve the classified operation failure. The journal retains
			// any cleanup that could not safely finish in this invocation.
			outcome = errors.Join(statusError(classify(outcome)), outcome, err)
		}
	}()
	file, err := dir.OpenFile(entry.PartialName, os.O_CREATE|os.O_EXCL|os.O_RDWR, privateFile)
	if errors.Is(err, os.ErrExist) {
		return statusError(StatusCollision)
	}
	if err != nil {
		return err
	}
	err = s.writePartial(ctx, file, &entry, metadata, produce, op)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	// The partial and its containing directory must survive a restart after
	// staging. Sync from the top down before binding the expected bytes.
	for _, parent := range []*os.Root{j.root, j.archives, dir} {
		if err := j.sync(parent); err != nil {
			return err
		}
	}
	if err := s.phase(ctx, op, PhasePublishing); err != nil {
		return err
	}
	staging = true
	publish, cancel := context.WithTimeout(context.Background(), catalogTimeout)
	defer cancel()
	if err := j.store.StageArchive(publish, entry.ID, entry.SizeBytes, entry.SHA256); err != nil {
		return statusError(StatusRecovery)
	}
	entry.State = profiles.ArchiveStaged
	// Publication uses the verified file identity and a same-directory
	// hard link, which cannot overwrite a foreign or previously ready file.
	candidate := entry
	candidate.SizeBytes = 0
	_, matches, err := inspectFile(publish, dir, entry.PartialName, entry.PartialKey, candidate)
	if err != nil || !matches {
		return statusError(StatusRecovery)
	}
	if err := dir.Link(entry.PartialName, entry.Basename); err != nil {
		code := StatusStorage
		if errors.Is(err, os.ErrExist) {
			code = StatusCollision
		}
		if err := j.failAndClean(publish, dir, entry, code); err != nil {
			return statusError(StatusRecovery)
		}
		return statusError(code)
	}
	if err := j.complete(publish, dir, entry, true); err != nil {
		return statusError(StatusRecovery)
	}
	return nil
}

func (s *Service) writePartial(
	ctx context.Context, file *os.File, entry *profiles.ArchiveRecovery, metadata archive.Metadata,
	produce func(context.Context, io.Writer) error, op *runningOperation,
) error {
	key, err := fileKey(file)
	if err != nil {
		return err
	}
	// The open handle establishes ownership during this process even if the
	// catalog write fails. Startup cleanup requires the recorded key.
	entry.PartialKey = key
	identify, cancel := context.WithTimeout(context.WithoutCancel(ctx), catalogTimeout)
	defer cancel()
	if err := s.journal.store.IdentifyArchivePartial(identify, entry.ID, key); err != nil {
		return err
	}
	counted := archiveWriter{dst: file, op: op}
	manifest, err := archive.Write(ctx, counted, metadata, limits(), produce)
	if err != nil {
		return err
	}
	if err := s.phase(ctx, op, PhaseVerifying); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	entry.SizeBytes, entry.SHA256, err = verifyPartial(ctx, file, manifest)
	return err
}

func (j *journal) failAndClean(ctx context.Context, dir *os.Root, entry profiles.ArchiveRecovery, code Status) error {
	if err := j.store.FailArchive(ctx, entry.ID, entry.State, string(code)); err != nil {
		return err
	}
	// The live writer already established ownership by exclusive creation
	// and file key. This avoids re-reading a large partial on a failed link.
	entry.SizeBytes = 0
	return j.cleanPartial(ctx, dir, entry)
}

type archiveWriter struct {
	dst io.Writer
	op  *runningOperation
}

func (w archiveWriter) Write(data []byte) (int, error) {
	count, err := w.dst.Write(data)
	w.op.bytes.Add(int64(count))
	return count, err
}
