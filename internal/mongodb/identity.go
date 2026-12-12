package mongodb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	markerDatabase   = "dbclutch_meta"
	markerCollection = "instance"
	markerID         = "server_identity"
	identityDomain   = "dbclutch/mongodb/deployment-uuid/v1:"
)

// Identity is stored only in the private catalog. The marker UUID itself
// never crosses the adapter boundary.
type Identity struct {
	ServerFingerprint string
	Database          string
}

type serverState struct {
	identity Identity
	server   tooling.Server
	leafDER  string
}

func (session *session) inspectState(ctx context.Context) (serverState, error) {
	admin := session.client.Database("admin")
	hello, err := admin.RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Raw()
	if err != nil {
		return serverState{}, session.safeError(ctx, err, ErrConnection)
	}
	if !standalone(hello) {
		return serverState{}, tooling.ErrUnsupported
	}

	build, err := admin.RunCommand(ctx, bson.D{{Key: "buildInfo", Value: 1}}).Raw()
	if err != nil {
		return serverState{}, session.safeError(ctx, err, ErrConnection)
	}
	version, ok := build.Lookup("version").StringValueOK()
	modules, array := build.Lookup("modules").ArrayOK()
	values, arrayErr := modules.Values()
	if !ok || !array || arrayErr != nil || len(values) != 0 {
		return serverState{}, tooling.ErrUnsupported
	}

	fcvDoc, err := admin.RunCommand(ctx, bson.D{{Key: "getParameter", Value: 1}, {Key: "featureCompatibilityVersion", Value: 1}}).Raw()
	if err != nil {
		return serverState{}, session.safeError(ctx, err, ErrVisibility)
	}
	fcv, ok := stableFCV(fcvDoc)
	if !ok {
		return serverState{}, tooling.ErrUnsupported
	}
	server, err := tooling.MongoDBServer(version, fcv)
	if err != nil {
		return serverState{}, err
	}

	if err := session.verifyAuthorization(ctx); err != nil {
		return serverState{}, err
	}
	fingerprint, err := session.readMarker(ctx)
	if err != nil {
		return serverState{}, err
	}
	return serverState{Identity{fingerprint, session.endpoint.Database}, server, session.leafDER}, nil
}

func standalone(doc bson.Raw) bool {
	fields, valid := fieldsOf(doc)
	if !valid {
		return false
	}
	writable, ok := fields["isWritablePrimary"].BooleanOK()
	if !ok || !writable {
		return false
	}
	for _, field := range []string{"msg", "mongos", "serviceId", "setName", "setVersion", "hosts", "passives", "arbiters",
		"primary", "secondary", "isreplicaset", "configsvr", "me", "electionId", "arbiterOnly", "hidden", "passive", "tags"} {
		if _, exists := fields[field]; exists {
			return false
		}
	}
	return true
}

func stableFCV(response bson.Raw) (string, bool) {
	root, valid := fieldsOf(response)
	if !valid {
		return "", false
	}
	fcv, valid := root["featureCompatibilityVersion"].DocumentOK()
	if !valid {
		return "", false
	}
	fields, valid := fieldsOf(fcv)
	if !valid || len(fields) != 1 {
		return "", false
	}
	return fields["version"].StringValueOK()
}

func (session *session) readMarker(ctx context.Context) (string, error) {
	collection := session.client.Database(markerDatabase).Collection(markerCollection)
	cursor, err := collection.Find(ctx, bson.D{}, options.Find().SetLimit(2))
	if err != nil {
		return "", session.safeError(ctx, err, ErrIdentity)
	}
	defer cursor.Close(ctx)
	if !cursor.Next(ctx) {
		return "", session.safeError(ctx, cursor.Err(), ErrIdentity)
	}
	fingerprint, ok := markerFingerprint(cursor.Current)
	if !ok || cursor.Next(ctx) || cursor.Err() != nil {
		return "", session.safeError(ctx, cursor.Err(), ErrIdentity)
	}
	return fingerprint, nil
}

func markerFingerprint(doc bson.Raw) (string, bool) {
	fields, valid := fieldsOf(doc)
	if !valid || len(fields) != 2 {
		return "", false
	}
	name, ok := fields["_id"].StringValueOK()
	subtype, data, binary := fields["uuid"].BinaryOK()
	if !ok || name != markerID || !binary || subtype != 4 || len(data) != 16 {
		return "", false
	}
	id := uuid.UUID(data)
	if id.Version() != 4 || id.Variant() != uuid.RFC4122 {
		return "", false
	}
	digest := sha256.Sum256(append([]byte(identityDomain), data...))
	return hex.EncodeToString(digest[:]), true
}

func (identity Identity) valid() bool {
	digest, err := hex.DecodeString(identity.ServerFingerprint)
	return err == nil && len(digest) == sha256.Size && [sha256.Size]byte(digest) != [sha256.Size]byte{} &&
		hex.EncodeToString(digest) == identity.ServerFingerprint && profiles.ValidMongoDBDatabase(identity.Database)
}

func fieldsOf(doc bson.Raw) (map[string]bson.RawValue, bool) {
	elements, err := doc.Elements()
	if err != nil {
		return nil, false
	}
	fields := make(map[string]bson.RawValue, len(elements))
	for _, element := range elements {
		key := element.Key()
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		fields[key] = element.Value()
	}
	return fields, true
}
