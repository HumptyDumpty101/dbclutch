package mongodb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

const (
	checkTimeout = 8 * time.Second
	scram        = "SCRAM-SHA-256"
)

var (
	ErrInput          = errors.New("invalid MongoDB operation input")
	ErrConnection     = errors.New("could not connect to MongoDB")
	ErrAuthentication = errors.New("MongoDB authentication failed")
	ErrTLS            = errors.New("could not verify the MongoDB backend TLS certificate")
	ErrIdentity       = errors.New("could not verify the MongoDB deployment identity")
	ErrVisibility     = errors.New("could not verify full MongoDB catalog visibility and required privileges")
	ErrScope          = errors.New("MongoDB source has no supported collections or contains unsupported objects")
	ErrCredentials    = errors.New("could not manage private MongoDB backup credentials")
	ErrDump           = errors.New("MongoDB backup failed")

	tlsFeatureExtension = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
)

type session struct {
	client   *mongo.Client
	endpoint profiles.Endpoint
	leafDER  string
	pinFault *atomic.Bool
}

func (session *session) leafPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(session.leafDER)})
}

// connect first binds this job to a CA- and hostname-verified peer. The driver
// then enforces the identical leaf on every monitor and authenticated socket.
func connect(ctx context.Context, endpoint profiles.Endpoint, password, expectedLeaf string) (*session, error) {
	var dialer net.Dialer
	return connectWith(ctx, endpoint, password, expectedLeaf, dialer.DialContext, mongo.Connect)
}

func connectWith(ctx context.Context, endpoint profiles.Endpoint, password, expectedLeaf string,
	dial func(context.Context, string, string) (net.Conn, error), open func(...*options.ClientOptions) (*mongo.Client, error),
) (*session, error) {
	issues, roots := profiles.ValidateMongoDBEndpoint(&endpoint)
	if len(issues) != 0 || !profiles.ValidMongoDBPassword(password) {
		return nil, ErrInput
	}
	address := net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
	leaf := expectedLeaf
	pinFault := new(atomic.Bool)
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: endpoint.Host, RootCAs: roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if !supportedTLSState(state) || (leaf != "" && leaf != string(state.PeerCertificates[0].Raw)) {
				pinFault.Store(true)
				return ErrTLS
			}
			return nil
		},
	}
	raw, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, safeError(ctx, err, ErrConnection)
	}
	conn := tls.Client(raw, config)
	err = conn.HandshakeContext(ctx)
	state := conn.ConnectionState()
	_ = raw.Close()
	if err != nil {
		return nil, safeError(ctx, err, ErrTLS)
	}
	// Establish the pin before the driver's background and authenticated
	// sockets can start. Reconnects already carry the approved pin.
	leaf = string(state.PeerCertificates[0].Raw)

	client, err := open(options.Client().
		SetHosts([]string{address}).SetDirect(true).SetAppName("dbclutch").
		SetAuth(options.Credential{AuthMechanism: scram, AuthSource: endpoint.AuthDatabase,
			Username: endpoint.Username, Password: password, PasswordSet: true}).
		SetTLSConfig(config).SetDisableOCSPEndpointCheck(true).
		SetConnectTimeout(checkTimeout).SetServerSelectionTimeout(checkTimeout).
		SetMaxPoolSize(1).SetRetryReads(false).SetRetryWrites(false))
	if err != nil {
		return nil, safeError(ctx, err, ErrConnection)
	}
	session := &session{client, endpoint, leaf, pinFault}
	if err := client.Ping(ctx, readpref.Primary()); err != nil {
		session.close()
		return nil, session.safeError(ctx, err, ErrConnection)
	}
	return session, nil
}

func supportedTLSState(state tls.ConnectionState) bool {
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || len(state.OCSPResponse) != 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	// The native tool uses this end-entity leaf as its single trust anchor. A
	// signing certificate would also admit a different leaf minted by its key.
	if !leaf.BasicConstraintsValid || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		return false
	}
	// The verified route uses private PKI without a revocation responder or
	// mandatory staple. Do not follow certificate-controlled OCSP URLs.
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			if len(cert.OCSPServer) != 0 {
				return false
			}
			for _, extension := range cert.Extensions {
				if extension.Id.Equal(tlsFeatureExtension) {
					return false
				}
			}
		}
	}
	return true
}

func (session *session) close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = session.client.Disconnect(ctx)
}

func (session *session) safeError(ctx context.Context, err, fallback error) error {
	if session.pinFault.Load() {
		return ErrTLS
	}
	return safeError(ctx, err, fallback)
}

func safeError(ctx context.Context, err, fallback error) error {
	if cancel := ctx.Err(); cancel != nil {
		return cancel
	}
	var commandError mongo.ServerError
	var tlsError *tls.CertificateVerificationError
	switch {
	case errors.Is(err, ErrTLS), errors.As(err, &tlsError):
		return ErrTLS
	case errors.As(err, &commandError) && commandError.HasErrorCode(18):
		return ErrAuthentication
	default:
		return fallback
	}
}

// TestConnection checks the authenticated standalone deployment. Access and
// object eligibility are checked independently for the selected operation.
func TestConnection(ctx context.Context, endpoint profiles.Endpoint, password string) profiles.ConnectionResult {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	conn, err := connect(ctx, endpoint, password, "")
	if err != nil {
		return connectionResult(err)
	}
	defer conn.close()
	state, err := conn.inspectState(ctx)
	if err == nil {
		_, err = conn.status(ctx, false)
	}
	if err != nil {
		return connectionResult(err)
	}
	return profiles.ConnectionResult{Status: profiles.ConnectionOK, ServerVersion: state.server.Version()}
}

func connectionResult(err error) profiles.ConnectionResult {
	status := profiles.ConnectionUnavailable
	switch {
	case errors.Is(err, ErrInput):
		status = profiles.ConnectionInvalid
	case errors.Is(err, ErrAuthentication):
		status = profiles.ConnectionAuth
	case errors.Is(err, ErrTLS):
		status = profiles.ConnectionTLS
	case errors.Is(err, ErrIdentity):
		status = profiles.ConnectionIdentity
	case errors.Is(err, tooling.ErrUnsupported):
		status = profiles.ConnectionVersion
	case errors.Is(err, context.DeadlineExceeded):
		status = profiles.ConnectionTimeout
	}
	return profiles.ConnectionResult{Status: status}
}
