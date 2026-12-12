package postgres

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

const (
	credentialDir = ".postgres-credentials"
	jobPrefix     = "pgdump-"
	mysqlPrefix   = "mysql-"
	mongoPrefix   = "mongodb-"
	jobMarker     = ".dbclutch-owner"
	passfileName  = "passfile"
	rootsName     = "roots.pem"
	optionsName   = "client.cnf"
	mongoConfig   = "config.yaml"
	emptyName     = "empty"
)

// CredentialStore stages native credentials while its caller holds exclusive ownership of the app data root.
type CredentialStore struct {
	root *os.Root
}

// OpenCredentialStore opens an app-private staging directory and recovers marked jobs under the caller's ownership lock.
func OpenCredentialStore(dataRoot *os.Root) (*CredentialStore, error) {
	if dataRoot == nil || !filepath.IsAbs(dataRoot.Name()) {
		return nil, ErrCredentials
	}
	if err := makeCredentialRoot(dataRoot); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrCredentials
	}
	root, _, err := openCredentialDir(dataRoot, credentialDir)
	if err != nil || root == nil {
		return nil, ErrCredentials
	}
	store := &CredentialStore{root: root}
	if err := store.recover(); err != nil {
		return nil, errors.Join(ErrCredentials, store.Close())
	}
	return store, nil
}

// Close releases the staging root after native jobs have stopped.
func (store *CredentialStore) Close() error {
	if err := store.root.Close(); err != nil {
		return ErrCredentials
	}
	return nil
}

func openCredentialDir(parent *os.Root, name string) (*os.Root, os.FileInfo, error) {
	expected, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !expected.IsDir() || credentialReparse(expected) {
		return nil, nil, nil
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, nil, err
	}
	private, err := checkCredentialDir(dir, expected)
	if err != nil || !private {
		return nil, nil, errors.Join(err, dir.Close())
	}
	return dir, expected, nil
}

func checkCredentialDir(dir *os.Root, expected os.FileInfo) (bool, error) {
	file, err := dir.Open(".")
	if err != nil {
		return false, err
	}
	private, err := checkCredentialHandle(file, expected, true)
	return private, errors.Join(err, file.Close())
}

func (store *CredentialStore) recover() error {
	list, err := store.root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(store.recoverJobs(list), list.Close())
}

func (store *CredentialStore) recoverJobs(list *os.File) error {
	for {
		names, err := list.Readdirnames(32)
		for _, name := range names {
			if !validCredentialJob(name, jobPrefix) && !validCredentialJob(name, mysqlPrefix) && !validCredentialJob(name, mongoPrefix) {
				continue
			}
			dir, expected, err := openCredentialDir(store.root, name)
			if err != nil {
				return err
			}
			if dir != nil {
				if err := store.cleanJob(name, dir, expected, false); err != nil {
					return err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func validCredentialJob(name, prefix string) bool {
	id, err := uuid.Parse(strings.TrimPrefix(name, prefix))
	return err == nil && id.Version() == 4 && name == prefix+id.String()
}

func markerContents(name string) string {
	switch {
	case strings.HasPrefix(name, mysqlPrefix):
		return "dbclutch mysql credentials v1\n" + name + "\n"
	case strings.HasPrefix(name, mongoPrefix):
		return "dbclutch mongodb credentials v1\n" + name + "\n"
	}
	return "dbclutch pgdump credentials v1\n" + name + "\n"
}

func (store *CredentialStore) withJob(passfile string, roots []byte, run func(string) error) (result error) {
	return store.withNativeJob(jobPrefix, passfileName, passfile, roots, run)
}

// MySQLCredentialPaths are confined to the marked owner-only staging directory.
type MySQLCredentialPaths struct {
	Directory, Options, Roots, Empty string
}

// WithMySQLJob stages a client option file and CA roots under the app's ownership lock.
func (store *CredentialStore) WithMySQLJob(options string, roots []byte, run func(MySQLCredentialPaths) error) error {
	if store == nil || len(roots) == 0 || run == nil {
		return ErrCredentials
	}
	return store.withNativeJob(mysqlPrefix, optionsName, options, roots, func(dir string) error {
		return run(MySQLCredentialPaths{
			Directory: dir, Options: filepath.Join(dir, optionsName),
			Roots: filepath.Join(dir, rootsName), Empty: filepath.Join(dir, emptyName),
		})
	})
}

// MongoDBCredentialPaths are confined to the marked owner-only staging directory.
type MongoDBCredentialPaths struct {
	Config, Leaf, Empty string
}

// WithMongoDBJob stages a tool config and a single verified TLS leaf.
func (store *CredentialStore) WithMongoDBJob(config string, leaf []byte, run func(MongoDBCredentialPaths) error) error {
	if store == nil || len(leaf) == 0 || run == nil {
		return ErrCredentials
	}
	return store.withNativeJob(mongoPrefix, mongoConfig, config, leaf, func(dir string) error {
		return run(MongoDBCredentialPaths{
			Config: filepath.Join(dir, mongoConfig), Leaf: filepath.Join(dir, rootsName), Empty: filepath.Join(dir, emptyName),
		})
	})
}

func (store *CredentialStore) withNativeJob(prefix, secretName, secret string, roots []byte, run func(string) error) (result error) {
	dir, cleanup, err := store.createJob(prefix)
	if err != nil {
		return ErrCredentials
	}
	defer func() {
		if err := cleanup(); err != nil {
			result = errors.Join(result, ErrCredentials)
		}
	}()
	if prefix != jobPrefix {
		if err := dir.Mkdir(emptyName, 0o700); err != nil {
			return ErrCredentials
		}
		empty, _, err := openCredentialDir(dir, emptyName)
		if err != nil || empty == nil || empty.Close() != nil {
			return ErrCredentials
		}
	}
	if err := writeCredential(dir, secretName, []byte(secret)); err != nil {
		return ErrCredentials
	}
	if len(roots) > 0 {
		if err := writeCredential(dir, rootsName, roots); err != nil {
			return ErrCredentials
		}
	}
	return run(dir.Name())
}

func (store *CredentialStore) createJob(prefix string) (*os.Root, func() error, error) {
	// The staging root can outlive many jobs, so check its privacy on each use.
	if private, err := checkCredentialDir(store.root, nil); err != nil || !private {
		return nil, nil, ErrCredentials
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, nil, err
	}
	name := prefix + id.String()
	if err := store.root.Mkdir(name, 0o700); err != nil {
		return nil, nil, err
	}
	dir, expected, err := openCredentialDir(store.root, name)
	if err != nil || dir == nil {
		return nil, nil, ErrCredentials
	}

	// The marker must be complete before the first secret byte can reach disk.
	if err := writeCredential(dir, jobMarker, []byte(markerContents(name))); err != nil {
		return nil, nil, errors.Join(err, dir.Close())
	}
	return dir, func() error { return store.cleanJob(name, dir, expected, prefix != jobPrefix) }, nil
}

func (store *CredentialStore) cleanJob(name string, dir *os.Root, expected os.FileInfo, strict bool) error {
	empty, err := cleanCredentialFiles(name, dir)
	if err := errors.Join(err, dir.Close()); err != nil {
		return err
	}
	if !empty {
		if strict {
			return ErrCredentials
		}
		return nil
	}
	return removeCredentialEntry(store.root, name, expected)
}

func cleanCredentialFiles(name string, dir *os.Root) (bool, error) {
	marker, markerInfo, err := openCredentialFile(dir, jobMarker)
	if err != nil || marker == nil {
		return false, err
	}
	want := markerContents(name)
	got, readErr := io.ReadAll(io.LimitReader(marker, int64(len(want)+1)))
	if err := errors.Join(readErr, marker.Close()); err != nil || string(got) != want {
		return false, err
	}

	// Leave the marker until secrets are gone so recovery can retry after another exit.
	secretName := passfileName
	switch {
	case strings.HasPrefix(name, mysqlPrefix):
		secretName = optionsName
	case strings.HasPrefix(name, mongoPrefix):
		secretName = mongoConfig
	}
	for _, filename := range []string{secretName, rootsName} {
		file, expected, err := openCredentialFile(dir, filename)
		if err != nil {
			return false, err
		}
		if file != nil {
			if err := errors.Join(file.Close(), removeCredentialEntry(dir, filename, expected)); err != nil {
				return false, err
			}
		}
	}
	if secretName != passfileName {
		empty, info, err := openCredentialDir(dir, emptyName)
		if err != nil {
			return false, err
		}
		if empty != nil {
			if err := errors.Join(empty.Close(), removeCredentialEntry(dir, emptyName, info)); err != nil {
				return false, err
			}
		}
	}

	list, err := dir.Open(".")
	if err != nil {
		return false, err
	}
	names, readErr := list.Readdirnames(2)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err := errors.Join(readErr, list.Close()); err != nil {
		return false, err
	}
	if len(names) != 1 || names[0] != jobMarker {
		return false, nil
	}
	return true, removeCredentialEntry(dir, jobMarker, markerInfo)
}

func removeCredentialEntry(dir *os.Root, name string, expected os.FileInfo) error {
	actual, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if credentialReparse(actual) || !os.SameFile(actual, expected) {
		return ErrCredentials
	}
	return dir.Remove(name)
}

func openCredentialFile(dir *os.Root, name string) (*os.File, os.FileInfo, error) {
	expected, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !expected.Mode().IsRegular() || credentialReparse(expected) {
		return nil, nil, nil
	}
	file, err := dir.Open(name)
	if err != nil {
		return nil, nil, err
	}
	private, err := checkCredentialHandle(file, expected, false)
	if err != nil || !private {
		return nil, nil, errors.Join(err, file.Close())
	}
	return file, expected, nil
}

func checkCredentialHandle(file *os.File, expected os.FileInfo, directory bool) (bool, error) {
	actual, err := file.Stat()
	if err != nil {
		return false, err
	}
	if credentialReparse(actual) || (expected != nil && !os.SameFile(actual, expected)) ||
		(directory && !actual.IsDir()) || (!directory && !actual.Mode().IsRegular()) {
		return false, nil
	}
	return privateCredentialHandle(file, actual)
}

func writeCredential(dir *os.Root, name string, data []byte) error {
	file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	private, err := checkCredentialHandle(file, nil, false)
	if err == nil && private {
		_, err = file.Write(data)
	} else if err == nil {
		err = ErrCredentials
	}
	return errors.Join(err, file.Close())
}
