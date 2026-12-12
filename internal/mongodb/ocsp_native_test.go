package mongodb

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestReconnectAuthenticatesOnlyAfterLeafVerification(t *testing.T) {
	certs, roots := fixtureCertificates(t, "", "")
	for _, tt := range []struct {
		name     string
		leaf     string
		host     string
		wantOpen bool
	}{
		{"first connection", "", "127.0.0.1", true},
		{"approved leaf", string(certs[0].Certificate[0]), "127.0.0.1", true},
		{"different leaf from same CA", string(certs[1].Certificate[0]), "127.0.0.1", false},
		{"approved leaf with wrong hostname", string(certs[0].Certificate[0]), "localhost", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), checkTimeout)
			defer cancel()
			var handshakeDone chan struct{}
			dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
				client, peer := net.Pipe()
				handshakeDone = make(chan struct{})
				go func() {
					defer close(handshakeDone)
					defer peer.Close()
					server := tls.Server(peer, &tls.Config{Certificates: certs[:1], MinVersion: tls.VersionTLS12})
					_ = server.HandshakeContext(ctx)
				}()
				return client, nil
			}
			opened := false
			open := func(...*options.ClientOptions) (*mongo.Client, error) {
				opened = true
				return nil, errors.New("synthetic driver's diagnostic")
			}
			endpoint := profiles.Endpoint{
				Host: tt.host, Port: 27017, Username: "fixture_user", Database: "source_db", AuthDatabase: "fixture_auth",
				TLSMode: profiles.TLSVerifyFull, CAPEM: string(roots),
			}
			conn, err := connectWith(ctx, endpoint, "synthetic fixture credential", tt.leaf, dial, open)
			if handshakeDone == nil {
				t.Fatal("did not attempt a TLS handshake")
			}
			<-handshakeDone
			want := ErrTLS
			if tt.wantOpen {
				want = ErrConnection
			}
			if conn != nil || err != want || opened != tt.wantOpen {
				t.Fatal("unexpected TLS result or authenticated driver path")
			}
		})
	}
}

// This opt-in check uses only generated certificates and loopback sockets.
// It needs the actual pinned tools in the app's registry directory layout.
func TestNativeOCSPDoesNotContactResponder(t *testing.T) {
	bundle := os.Getenv("DBCLUTCH_MONGODB_BUNDLE_ROOT")
	if bundle == "" || runtime.GOOS != "darwin" || runtime.GOARCH != "amd64" {
		t.Skip("requires the pinned macOS Intel MongoDB bundle")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server, err := tooling.MongoDBServer("8.0.38", "8.0")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tooling.Resolve(ctx, bundle, server)
	if err != nil {
		t.Fatal(err)
	}
	dump, err := pair.DumpPath(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restore, err := pair.RestorePath(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int64
	responderListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	responder := &httptest.Server{Listener: responderListener, Config: &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	}}
	responder.Start()
	defer responder.Close()
	certs, roots := fixtureCertificates(t, responder.URL+"/ocsp")
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: certs, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			// Only serve the TLS transport. No MongoDB commands execute.
			_, _ = io.CopyN(io.Discard, conn, 16)
			_ = conn.Close()
		}
	}()
	defer func() { _ = listener.Close(); <-stopped }()

	endpoint := profiles.Endpoint{
		Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
		Username: "fixture_user", Database: "source_db", AuthDatabase: "fixture_auth",
		TLSMode: profiles.TLSVerifyFull, CAPEM: string(roots),
	}
	const password = "synthetic local fixture credential"
	if conn, err := connect(ctx, endpoint, password, ""); !errors.Is(err, ErrTLS) {
		if conn != nil {
			conn.close()
		}
		t.Fatal("Go preflight did not reject an OCSP-dependent leaf")
	}
	if hits.Load() != 0 {
		t.Fatal("Go preflight contacted the responder")
	}

	appRoot, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer appRoot.Close()
	credentials, err := postgres.OpenCredentialStore(appRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer credentials.Close()

	config, err := nativeConfig(endpoint, password)
	if err != nil {
		t.Fatal(err)
	}
	config = strings.Replace(config, "serverSelectionTimeoutMS="+strconv.FormatInt(checkTimeout.Milliseconds(), 10), "serverSelectionTimeoutMS=1000", 1)
	for _, tt := range []struct {
		name  string
		tool  string
		flags []string
	}{
		{"dump", dump, dumpArgs("source_db")},
		{"restore", restore, restoreArgs("source_db", "target_db")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, disabled := range []bool{false, true} {
				before := hits.Load()
				job := config
				if !disabled {
					job = strings.Replace(config, "tlsDisableOCSPEndpointCheck=true", "tlsDisableOCSPEndpointCheck=false", 1)
				}
				// Use the private CA for this control so the stock client
				// has an issuer for OCSP. The adapter's own job uses its leaf.
				err := credentials.WithMongoDBJob(job, roots, func(paths postgres.MongoDBCredentialPaths) error {
					cmd := nativeCommand(ctx, tt.tool, paths, tt.flags)
					if err := cmd.Run(); err == nil || ctx.Err() != nil {
						return errors.New("unexpected native probe result")
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if contacted := hits.Load() > before; contacted == disabled {
					t.Fatalf("native OCSP endpoint contact = %v with endpoint checking disabled = %v", contacted, disabled)
				}
			}
		})
	}
}

func fixtureCertificates(t *testing.T, ocspURLs ...string) ([]tls.Certificate, []byte) {
	t.Helper()
	caPublic, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dbclutch OCSP fixture"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, root, root, caPublic, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certs := make([]tls.Certificate, len(ocspURLs))
	for i, endpoint := range ocspURLs {
		leafPublic, leafKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i) + 2), Subject: pkix.Name{CommonName: "dbclutch TLS endpoint"},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if endpoint != "" {
			leaf.OCSPServer = []string{endpoint}
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafPublic, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certs[i] = tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}
	}
	return certs, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}
