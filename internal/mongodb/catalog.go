package mongodb

import (
	"context"
	"crypto/sha256"
	"regexp"
	"slices"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const catalogBatchSize = 64

// Reserve room for any supported destination database and its separator in
// MongoDB's 255-byte standalone namespace limit. The alphabet excludes all
// metacharacters used by the native namespace matcher and the system prefix.
var collectionName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,190}$`)

func (session *session) collections(ctx context.Context) (*mongo.Cursor, error) {
	database := session.client.Database(session.endpoint.Database)
	cursor, err := database.RunCommandCursor(ctx, bson.D{
		{Key: "listCollections", Value: 1},
		{Key: "nameOnly", Value: false},
		{Key: "authorizedCollections", Value: false},
		{Key: "cursor", Value: bson.D{{Key: "batchSize", Value: catalogBatchSize}}},
	})
	if err != nil {
		return nil, session.safeError(ctx, err, ErrVisibility)
	}
	return cursor, nil
}

func (session *session) confirmEmpty(ctx context.Context) error {
	cursor, err := session.collections(ctx)
	if err != nil {
		return err
	}
	defer cursor.Close(ctx)
	if cursor.Next(ctx) {
		return ErrTargetNotEmpty
	}
	if err := cursor.Err(); err != nil {
		return session.safeError(ctx, err, ErrVisibility)
	}
	return ctx.Err()
}

func (session *session) sourceCatalog(ctx context.Context) ([sha256.Size]byte, error) {
	if err := session.confirmSourceName(ctx); err != nil {
		return [sha256.Size]byte{}, err
	}
	collections, err := session.collections(ctx)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer collections.Close(ctx)
	digests := make(map[string][sha256.Size]byte)
	seen := make(map[string]bool)
	database := session.client.Database(session.endpoint.Database)
	for collections.Next(ctx) {
		name, ok := ordinaryCollection(collections.Current, session.endpoint.Database)
		folded := strings.ToLower(name)
		if !ok || seen[folded] {
			return [sha256.Size]byte{}, ErrScope
		}
		seen[folded] = true
		metadata := sha256.Sum256(collections.Current)
		indexes, err := session.collectionIndexes(ctx, database, name)
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		pair := append(metadata[:], indexes[:]...)
		digests[name] = sha256.Sum256(pair)
	}
	if err := collections.Err(); err != nil {
		return [sha256.Size]byte{}, session.safeError(ctx, err, ErrVisibility)
	}
	if len(digests) == 0 {
		return [sha256.Size]byte{}, ErrScope
	}
	return catalogDigest(digests), ctx.Err()
}

func (session *session) confirmSourceName(ctx context.Context) error {
	database := session.endpoint.Database
	// Confirm the stored spelling before the dump. The exact-name filter and
	// authorized-only listing use the same scoped privileges as the catalog.
	response, err := session.client.Database("admin").RunCommand(ctx, bson.D{
		{Key: "listDatabases", Value: 1}, {Key: "nameOnly", Value: true}, {Key: "authorizedDatabases", Value: true},
		{Key: "filter", Value: bson.D{{Key: "name", Value: database}}},
	}).Raw()
	if err != nil {
		return session.safeError(ctx, err, ErrVisibility)
	}
	entries, ok := response.Lookup("databases").ArrayOK()
	names, err := entries.Values()
	if !ok || err != nil || len(names) != 1 {
		return ErrScope
	}
	entry, _ := names[0].DocumentOK()
	fields, valid := fieldsOf(entry)
	name, _ := fields["name"].StringValueOK()
	if !valid || len(fields) != 1 || name != database {
		return ErrScope
	}
	return ctx.Err()
}

func (session *session) collectionIndexes(ctx context.Context, database *mongo.Database, name string) ([sha256.Size]byte, error) {
	cursor, err := database.RunCommandCursor(ctx, bson.D{
		{Key: "listIndexes", Value: name},
		{Key: "cursor", Value: bson.D{{Key: "batchSize", Value: catalogBatchSize}}},
	})
	if err != nil {
		return [sha256.Size]byte{}, session.safeError(ctx, err, ErrVisibility)
	}
	defer cursor.Close(ctx)
	digests := make(map[string][sha256.Size]byte)
	for cursor.Next(ctx) {
		index, ok := ordinaryIndex(cursor.Current, session.endpoint.Database+"."+name)
		if _, exists := digests[index]; !ok || exists {
			return [sha256.Size]byte{}, ErrScope
		}
		digests[index] = sha256.Sum256(cursor.Current)
	}
	if err := cursor.Err(); err != nil {
		return [sha256.Size]byte{}, session.safeError(ctx, err, ErrVisibility)
	}
	if _, found := digests["_id_"]; !found {
		return [sha256.Size]byte{}, ErrScope
	}
	return catalogDigest(digests), nil
}

func catalogDigest(items map[string][sha256.Size]byte) [sha256.Size]byte {
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	slices.Sort(names)
	hash := sha256.New()
	for _, name := range names {
		digest := items[name]
		_, _ = hash.Write(digest[:])
	}
	return [sha256.Size]byte(hash.Sum(nil))
}

func ordinaryCollection(doc bson.Raw, database string) (string, bool) {
	fields, valid := fieldsOf(doc)
	name, _ := fields["name"].StringValueOK()
	kind, _ := fields["type"].StringValueOK()
	options, _ := fields["options"].DocumentOK()
	infoDoc, _ := fields["info"].DocumentOK()
	info, known := fieldsOf(infoDoc)
	readOnly, hasReadOnly := info["readOnly"].BooleanOK()
	idType, id, hasUUID := info["uuid"].BinaryOK()
	index, _ := fields["idIndex"].DocumentOK()
	idName, ordinary := ordinaryIndex(index, database+"."+name)
	return name, valid && len(fields) == 5 && collectionName.MatchString(name) && kind == "collection" && ordinaryOptions(options) &&
		known && len(info) == 2 && hasReadOnly && !readOnly && hasUUID && idType == 4 && len(id) == 16 && ordinary && idName == "_id_"
}

func ordinaryOptions(doc bson.Raw) bool {
	fields, valid := fieldsOf(doc)
	if !valid {
		return false
	}
	for key, value := range fields {
		switch key {
		case "validator":
			validator, ok := value.DocumentOK()
			if !ok || validator.Validate() != nil {
				return false
			}
		case "validationLevel":
			level, _ := value.StringValueOK()
			if level != "strict" && level != "moderate" && level != "off" {
				return false
			}
		case "validationAction":
			action, _ := value.StringValueOK()
			if action != "error" && action != "warn" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func ordinaryIndex(doc bson.Raw, namespace string) (string, bool) {
	fields, valid := fieldsOf(doc)
	version, _ := fields["v"].Int32OK()
	name, _ := fields["name"].StringValueOK()
	keys, _ := fields["key"].DocumentOK()
	entries, known := fieldsOf(keys)
	if !valid || version != 2 || name == "" || !known || len(entries) == 0 {
		return "", false
	}
	for key, value := range entries {
		direction, ok := value.Int32OK()
		if !ok || (direction != 1 && direction != -1) || key == "" || strings.ContainsRune(key, '$') {
			return "", false
		}
	}
	if name == "_id_" {
		direction, _ := entries["_id"].Int32OK()
		if len(entries) != 1 || direction != 1 {
			return "", false
		}
	}
	for key, value := range fields {
		switch key {
		case "v", "name", "key":
		case "unique":
			if _, ok := value.BooleanOK(); !ok {
				return "", false
			}
		case "ns":
			if value, _ := value.StringValueOK(); value != namespace {
				return "", false
			}
		default:
			return "", false
		}
	}
	return name, true
}
