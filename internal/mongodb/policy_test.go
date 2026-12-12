package mongodb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

func rawDocument(t *testing.T, d bson.D) bson.Raw {
	t.Helper()
	raw, err := bson.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMarkerFingerprint(t *testing.T) {
	id := uuid.MustParse("27a82dc1-8f6c-4e04-bbb0-236271913d64")
	valid := bson.Binary{Subtype: 4, Data: id[:]}
	digest := sha256.Sum256(append([]byte("dbclutch/mongodb/deployment-uuid/v1:"), id[:]...))
	tests := []struct {
		name   string
		fields bson.D
		ok     bool
	}{
		{"binary UUID v4", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: valid}}, true},
		{"legacy subtype", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: bson.Binary{Subtype: 3, Data: id[:]}}}, false},
		{"wrong length", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: bson.Binary{Subtype: 4, Data: id[:15]}}}, false},
		{"zero", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: bson.Binary{Subtype: 4, Data: make([]byte, 16)}}}, false},
		{"string", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: id.String()}}, false},
		{"wrong id", bson.D{{Key: "_id", Value: "different"}, {Key: "uuid", Value: valid}}, false},
		{"duplicate", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: valid}, {Key: "uuid", Value: valid}}, false},
		{"extra", bson.D{{Key: "_id", Value: markerID}, {Key: "uuid", Value: valid}, {Key: "name", Value: "other"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash, ok := markerFingerprint(rawDocument(t, tt.fields))
			if ok != tt.ok || (ok && hash != hex.EncodeToString(digest[:])) || (!ok && hash != "") {
				t.Fatalf("marker acceptance = %v", ok)
			}
		})
	}
}

func TestStandaloneAndStableFCV(t *testing.T) {
	for _, tt := range []struct {
		name  string
		reply bson.D
		ok    bool
	}{
		{"standalone", bson.D{{Key: "isWritablePrimary", Value: true}}, true},
		{"secondary", bson.D{{Key: "isWritablePrimary", Value: false}}, false},
		{"router", bson.D{{Key: "isWritablePrimary", Value: true}, {Key: "msg", Value: "isdbgrid"}}, false},
		{"replica", bson.D{{Key: "isWritablePrimary", Value: true}, {Key: "setName", Value: "rs0"}}, false},
		{"hidden fields", bson.D{{Key: "isWritablePrimary", Value: true}, {Key: "passives", Value: bson.A{}}}, false},
		{"ambiguous", bson.D{{Key: "isWritablePrimary", Value: false}, {Key: "isWritablePrimary", Value: true}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if standalone(rawDocument(t, tt.reply)) != tt.ok {
				t.Fatal("unexpected topology")
			}
		})
	}

	for _, tt := range []struct {
		name string
		fcv  any
		ok   bool
	}{
		{"stable", bson.D{{Key: "version", Value: "8.0"}}, true},
		{"transition", bson.D{{Key: "version", Value: "8.0"}, {Key: "targetVersion", Value: nil}}, false},
		{"unknown field", bson.D{{Key: "version", Value: "8.0"}, {Key: "previousVersion", Value: "7.0"}}, false},
		{"duplicate", bson.D{{Key: "version", Value: "8.0"}, {Key: "version", Value: "8.0"}}, false},
		{"missing", bson.D{}, false},
		{"scalar", "8.0", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			version, ok := stableFCV(rawDocument(t, bson.D{{Key: "featureCompatibilityVersion", Value: tt.fcv}}))
			if ok != tt.ok || (ok && version != "8.0") {
				t.Fatal("unexpected FCV")
			}
		})
	}
}

func TestLeafPolicy(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*tls.ConnectionState, *x509.Certificate, *x509.Certificate)
		ok     bool
	}{
		{"private verified PKI", func(*tls.ConnectionState, *x509.Certificate, *x509.Certificate) {}, true},
		{"no verified chain", func(s *tls.ConnectionState, _, _ *x509.Certificate) { s.VerifiedChains = nil }, false},
		{"CA as leaf", func(_ *tls.ConnectionState, leaf, _ *x509.Certificate) { leaf.IsCA = true }, false},
		{"missing constraints", func(_ *tls.ConnectionState, leaf, _ *x509.Certificate) { leaf.BasicConstraintsValid = false }, false},
		{"signing leaf", func(_ *tls.ConnectionState, leaf, _ *x509.Certificate) { leaf.KeyUsage = x509.KeyUsageCertSign }, false},
		{"leaf OCSP URL", func(_ *tls.ConnectionState, leaf, _ *x509.Certificate) {
			leaf.OCSPServer = []string{"http://127.0.0.1/ocsp"}
		}, false},
		{"issuer OCSP URL", func(_ *tls.ConnectionState, _, issuer *x509.Certificate) {
			issuer.OCSPServer = []string{"http://127.0.0.1/ocsp"}
		}, false},
		{"stapled response", func(s *tls.ConnectionState, _, _ *x509.Certificate) { s.OCSPResponse = []byte{1} }, false},
		{"must staple extension", func(_ *tls.ConnectionState, leaf, _ *x509.Certificate) {
			leaf.Extensions = []pkix.Extension{{Id: tlsFeatureExtension, Value: []byte{48, 3, 2, 1, 5}}}
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			leaf := &x509.Certificate{BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
			issuer := &x509.Certificate{BasicConstraintsValid: true, IsCA: true}
			state := tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{leaf, issuer}, VerifiedChains: [][]*x509.Certificate{{leaf, issuer}},
			}
			tt.change(&state, leaf, issuer)
			if supportedTLSState(state) != tt.ok {
				t.Fatal("unexpected certificate policy")
			}
		})
	}
}

func TestNativeConfigurationAndFlags(t *testing.T) {
	const password = `  å @ : / # ? % [] ' " \ end `
	endpoint := profiles.Endpoint{Host: "::1", Port: 27017, Username: "operator@team", AuthDatabase: "signins"}
	raw, err := nativeConfig(endpoint, password)
	if err != nil {
		t.Fatal("serialize native config")
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(raw), &fields); err != nil || len(fields) != 2 || fields["password"] != password {
		t.Fatal("native config password did not round trip")
	}
	uri, err := url.Parse(fields["uri"])
	if err != nil {
		t.Fatal("native URI did not round trip")
	}
	if _, exists := uri.User.Password(); exists {
		t.Fatal("password appeared in native URI")
	}
	query := uri.Query()
	if uri.Scheme != "mongodb" || uri.Host != "[::1]:27017" || uri.User.Username() != "operator@team" ||
		query.Get("authSource") != "signins" || query.Get("authMechanism") != "SCRAM-SHA-256" ||
		query.Get("tlsDisableOCSPEndpointCheck") != "true" || query.Get("directConnection") != "true" ||
		query.Get("retryWrites") != "false" {
		t.Fatal("native URI does not bind the approved connection options")
	}
	paths := postgres.MongoDBCredentialPaths{Config: "/fixture/config", Leaf: "/fixture/leaf", Empty: "/fixture/empty"}
	cmd := nativeCommand(context.Background(), "/fixture/bin/mongorestore", paths, restoreArgs("source_1", "target-2"))
	want := []string{"/fixture/bin/mongorestore", "--config=/fixture/config", "--ssl", "--sslCAFile=/fixture/leaf",
		"--archive", "--nsInclude=source_1.*", "--nsFrom=source_1.*", "--nsTo=target-2.*",
		"--stopOnError", "--numParallelCollections=1", "--numInsertionWorkersPerCollection=1"}
	if !slices.Equal(cmd.Args, want) || cmd.Dir != paths.Empty || cmd.Stderr != nil || cmd.Stdout != nil {
		t.Fatal("unexpected restore process specification")
	}
	for _, env := range cmd.Env {
		if strings.Contains(env, password) || strings.Contains(env, endpoint.Username) {
			t.Fatal("native environment contains credentials")
		}
	}
}

func TestReplayRequiresTerminalVerification(t *testing.T) {
	for _, tt := range []struct {
		name string
		r    io.Reader
		ok   bool
	}{
		{"exact", strings.NewReader("archive"), true},
		{"short", strings.NewReader("archiv"), false},
		{"extra", strings.NewReader("archive!"), false},
		{"bad trailer", io.MultiReader(strings.NewReader("archive"), archiveErrorReader{}), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			err := copyVerified(&out, tt.r, int64(len("archive")))
			if (err == nil) != tt.ok || (err != nil && err != ErrRestoreReplay) || out.Len() > len("archive") {
				t.Fatal("unexpected replay result")
			}
		})
	}
}

type archiveErrorReader struct{}

func (archiveErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic corrupt trailer")
}

func TestEffectivePrivileges(t *testing.T) {
	entry := func(db, collection string, actions ...string) bson.D {
		return bson.D{
			{Key: "resource", Value: bson.D{{Key: "db", Value: db}, {Key: "collection", Value: collection}}},
			{Key: "actions", Value: actions},
		}
	}
	cluster := bson.D{
		{Key: "resource", Value: bson.D{{Key: "cluster", Value: true}}},
		{Key: "actions", Value: bson.A{"getParameter"}},
	}
	marker := entry(markerDatabase, markerCollection, "find")
	sourceActions := []string{"find", "listCollections", "listIndexes"}
	targetActions := []string{"insert", "listCollections", "createIndex"}
	for _, tt := range []struct {
		name    string
		entries bson.A
		restore bool
		ok      bool
	}{
		{"scoped backup", bson.A{cluster, marker, entry("orders", "", sourceActions...)}, false, true},
		{"multiple backup databases", bson.A{cluster, marker, entry("orders", "", sourceActions...), entry("logs", "", sourceActions...)}, false, false},
		{"unrelated backup catalog", bson.A{cluster, marker, entry("orders", "", sourceActions...), entry("logs", "", "listCollections")}, false, false},
		{"ambiguous backup database", bson.A{cluster, marker, entry("orders", "", sourceActions...), entry("Orders", "", sourceActions...)}, false, false},
		{"scoped restore", bson.A{cluster, marker, entry("orders", "", targetActions...)}, true, true},
		{"wrong target privilege", bson.A{cluster, marker, entry("orders", "", sourceActions...)}, true, false},
		{"excess restore privilege", bson.A{cluster, marker, entry("orders", "", append(slices.Clone(targetActions), "dropCollection")...)}, true, false},
		{"excess restore namespace", bson.A{cluster, marker, entry("orders", "", targetActions...), entry("other", "", "insert")}, true, false},
		{"global database scope", bson.A{cluster, marker, entry("", "", targetActions...)}, true, false},
		{"limited collections", bson.A{cluster, marker, entry("orders", "accounting", targetActions...)}, true, false},
		{"no marker scope", bson.A{cluster, entry("orders", "", targetActions...)}, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			priv, _ := rawDocument(t, bson.D{{Key: "privileges", Value: tt.entries}}).Lookup("privileges").ArrayOK()
			if validGrants(priv, "orders", tt.restore) != tt.ok {
				t.Fatal("unexpected grants result")
			}
		})
	}
}

func TestAuthorizationCheckRequiresServerCommandDenial(t *testing.T) {
	denied := mongo.CommandError{Code: 13, Name: "Unauthorized"}
	for _, tt := range []struct {
		name     string
		response error
		canceled bool
		pinFault bool
		want     error
	}{
		{name: "command denied", response: denied},
		{name: "wrapped command denied", response: fmt.Errorf("synthetic context: %w", denied)},
		{name: "command succeeded", want: ErrVisibility},
		{name: "unrecognized namespace", response: mongo.CommandError{Code: 26}, want: ErrVisibility},
		{name: "authentication failed", response: mongo.CommandError{Code: 18}, want: ErrAuthentication},
		{name: "lookalike error", response: errors.New("synthetic unauthorized 13"), want: ErrVisibility},
		{name: "write error code", response: mongo.WriteException{WriteErrors: mongo.WriteErrors{{Code: 13}}}, want: ErrVisibility},
		{name: "context canceled", response: denied, canceled: true, want: context.Canceled},
		{name: "TLS verification failed", response: denied, pinFault: true, want: ErrTLS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.canceled {
				cancel()
			}
			conn := session{pinFault: new(atomic.Bool)}
			conn.pinFault.Store(tt.pinFault)
			if err := conn.authorizationResult(ctx, tt.response); err != tt.want {
				t.Fatal("unexpected authorization result")
			}
		})
	}
}

func TestOrdinaryCatalogScope(t *testing.T) {
	idIndex := bson.D{
		{Key: "v", Value: 2},
		{Key: "name", Value: "_id_"},
		{Key: "key", Value: bson.D{{Key: "_id", Value: 1}}},
	}
	collection := func(name, kind string, options bson.D, readOnly bool) bson.Raw {
		return rawDocument(t, bson.D{
			{Key: "name", Value: name}, {Key: "type", Value: kind}, {Key: "options", Value: options},
			{Key: "info", Value: bson.D{
				{Key: "readOnly", Value: readOnly}, {Key: "uuid", Value: bson.Binary{Subtype: 4, Data: make([]byte, 16)}},
			}},
			{Key: "idIndex", Value: idIndex},
		})
	}
	for _, tt := range []struct {
		name    string
		doc     bson.Raw
		allowed bool
	}{
		{"default options", collection("orders", "collection", bson.D{}, false), true},
		{"validator", collection("orders", "collection", bson.D{
			{Key: "validator", Value: bson.D{{Key: "name", Value: bson.D{{Key: "$type", Value: "string"}}}}},
			{Key: "validationAction", Value: "error"}, {Key: "validationLevel", Value: "strict"},
		}, false), true},
		{"view", collection("orders", "view", bson.D{}, true), false},
		{"time series", collection("orders", "timeseries", bson.D{}, false), false},
		{"capped", collection("orders", "collection", bson.D{{Key: "capped", Value: true}}, false), false},
		{"system data", collection("system.js", "collection", bson.D{}, false), false},
		{"wildcard", collection("orders*$x$", "collection", bson.D{}, false), false},
		{"unsupported option", collection("orders", "collection", bson.D{{Key: "changeStreamPreAndPostImages", Value: bson.D{}}}, false), false},
		{"supported option malformed", collection("orders", "collection", bson.D{{Key: "validator", Value: false}}, false), false},
		{"read only", collection("orders", "collection", bson.D{}, true), false},
		{"missing metadata", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := ordinaryCollection(tt.doc, "source"); ok != tt.allowed {
				t.Fatal("unexpected collection scope")
			}
		})
	}

	for _, tt := range []struct {
		name    string
		entries bson.D
		extra   bson.D
		allowed bool
	}{
		{"ordered compound", bson.D{{Key: "b", Value: 1}, {Key: "a", Value: -1}}, bson.D{{Key: "unique", Value: true}}, true},
		{"wildcard", bson.D{{Key: "$**", Value: 1}}, nil, false},
		{"text", bson.D{{Key: "body", Value: "text"}}, nil, false},
		{"partial", bson.D{{Key: "a", Value: 1}}, bson.D{{Key: "partialFilterExpression", Value: bson.D{}}}, false},
		{"unfinished", bson.D{{Key: "a", Value: 1}}, bson.D{{Key: "buildUUID", Value: "example"}}, false},
		{"namespace mismatch", bson.D{{Key: "a", Value: 1}}, bson.D{{Key: "ns", Value: "other.orders"}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			index := bson.D{{Key: "v", Value: 2}, {Key: "name", Value: "idx"}, {Key: "key", Value: tt.entries}}
			if _, ok := ordinaryIndex(rawDocument(t, append(index, tt.extra...)), "source.orders"); ok != tt.allowed {
				t.Fatal("unexpected index scope")
			}
		})
	}
}
