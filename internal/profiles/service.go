package profiles

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	catalogTimeout    = 5 * time.Second
	connectionTimeout = 8 * time.Second
)

var (
	errLoadProfiles = errors.New("Could not open saved profiles. Try again.")
	errSaveProfile  = errors.New("Could not save the profile. Try again.")
)

type repository interface {
	list(context.Context) ([]Profile, error)
	save(context.Context, SaveInput) (Profile, error)
}

// Service is the Wails boundary for profile data and single-use connection tests.
type Service struct {
	store        repository
	testSlot     chan struct{}
	mongoDBProbe MongoDBProbe
}

// MongoDBProbe is provided by the MongoDB adapter, which also uses profile validation.
type MongoDBProbe func(context.Context, Endpoint, string) ConnectionResult

// NewService constructs the app's profile bindings.
func NewService(store *Store, mongoDBProbe ...MongoDBProbe) *Service {
	service := &Service{store: store, testSlot: make(chan struct{}, 1)}
	if len(mongoDBProbe) != 0 {
		service.mongoDBProbe = mongoDBProbe[0]
	}
	return service
}

// ListProfiles returns the current catalog in display order.
func (s *Service) ListProfiles(ctx context.Context) ([]Profile, error) {
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()

	items, err := s.store.list(ctx)
	if err != nil {
		return nil, errLoadProfiles
	}
	return items, nil
}

// SaveProfile creates a profile or edits the revision the user opened.
func (s *Service) SaveProfile(ctx context.Context, input SaveInput) (SaveResult, error) {
	if issues := validateSave(&input); len(issues) != 0 {
		return SaveResult{Errors: issues}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()

	profile, err := s.store.save(ctx, input)
	switch {
	case errors.Is(err, errStaleProfile):
		return SaveResult{Errors: []FieldError{{"profile", "This profile changed since it was opened. Reopen it and try again."}}}, nil
	case errors.Is(err, errPinnedProfile):
		return SaveResult{Errors: []FieldError{{"profile", "Wait for the restore to finish before editing this profile."}}}, nil
	case err != nil:
		return SaveResult{}, errSaveProfile
	default:
		return SaveResult{Profile: &profile}, nil
	}
}

// TestConnection uses the password once and returns only a classified outcome.
func (s *Service) TestConnection(ctx context.Context, endpoint Endpoint, password string) ConnectionResult {
	return s.testConnection(ctx, EnginePostgreSQL, endpoint, password)
}

// TestMySQLConnection uses the password once to check a verified Oracle MySQL connection.
func (s *Service) TestMySQLConnection(ctx context.Context, endpoint Endpoint, password string) ConnectionResult {
	return s.testConnection(ctx, EngineMySQL, endpoint, password)
}

// TestMariaDBConnection checks a verified MariaDB session and the durable instance identifier.
func (s *Service) TestMariaDBConnection(ctx context.Context, endpoint Endpoint, password string) ConnectionResult {
	return s.testConnection(ctx, EngineMariaDB, endpoint, password)
}

// TestMongoDBConnection checks a verified MongoDB connection with the explicit authentication database.
func (s *Service) TestMongoDBConnection(ctx context.Context, endpoint Endpoint, password string) ConnectionResult {
	return s.testConnection(ctx, EngineMongoDB, endpoint, password)
}

func (s *Service) testConnection(ctx context.Context, engine Engine, endpoint Endpoint, password string) ConnectionResult {
	var issues []FieldError
	switch engine {
	case EngineMySQL, EngineMariaDB:
		if engine == EngineMariaDB {
			issues, _ = validateMariaDBEndpoint(&endpoint)
		} else {
			issues, _ = validateMySQLEndpoint(&endpoint)
		}
		if !validMySQLPassword(password) {
			issues = append(issues, FieldError{"password", "Enter a single-line password of up to 4096 UTF-8 bytes."})
		}
	case EngineMongoDB:
		issues, _ = ValidateMongoDBEndpoint(&endpoint)
		if !ValidMongoDBPassword(password) {
			issues = append(issues, FieldError{"password", "Enter a single-line password of up to 4096 UTF-8 bytes."})
		}
	default:
		issues = validateEndpoint(&endpoint)
		if !validPassword(password) {
			issues = append(issues, FieldError{"password", "Enter a password of up to 4096 UTF-8 bytes."})
		}
	}
	if len(issues) != 0 {
		return ConnectionResult{Status: ConnectionInvalid, Errors: issues}
	}

	select {
	case s.testSlot <- struct{}{}:
		defer func() { <-s.testSlot }()
	default:
		return ConnectionResult{Status: ConnectionBusy}
	}

	ctx, cancel := context.WithTimeout(ctx, connectionTimeout)
	defer cancel()
	switch engine {
	case EngineMySQL:
		return probeMySQL(ctx, endpoint, password)
	case EngineMariaDB:
		return probeMariaDB(ctx, endpoint, password)
	case EngineMongoDB:
		if s.mongoDBProbe == nil {
			return ConnectionResult{Status: ConnectionUnavailable}
		}
		return s.mongoDBProbe(ctx, endpoint, password)
	}
	config, err := postgresConfig(endpoint, password)
	if err != nil {
		return ConnectionResult{Status: ConnectionUnavailable}
	}
	return probePostgres(ctx, config)
}

func validPassword(password string) bool {
	return password != "" && len(password) <= maxPasswordBytes && utf8.ValidString(password) && !strings.ContainsRune(password, 0)
}
