package mongodb

import (
	"context"
	"errors"
	"slices"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	authorizationProbeCollection = "authorization_probe"
	unauthorizedCode             = 13
)

func (session *session) verifyAuthorization(ctx context.Context) error {
	// The scoped account has no find grant on this reserved namespace. The
	// empty membership filter cannot return documents even if access is allowed.
	// The driver sets the server-side time limit from the preflight deadline.
	err := session.client.Database(markerDatabase).RunCommand(ctx, bson.D{
		{Key: "find", Value: authorizationProbeCollection},
		{Key: "filter", Value: bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: bson.A{}}}}}},
		{Key: "limit", Value: 1}, {Key: "singleBatch", Value: true},
	}).Err()
	return session.authorizationResult(ctx, err)
}

func (session *session) authorizationResult(ctx context.Context, err error) error {
	var commandError mongo.CommandError
	if ctx.Err() == nil && !session.pinFault.Load() && errors.As(err, &commandError) && commandError.Code == unauthorizedCode {
		return nil
	}
	return session.safeError(ctx, err, ErrVisibility)
}

func (session *session) status(ctx context.Context, showPrivileges bool) (map[string]bson.RawValue, error) {
	response, err := session.client.Database("admin").RunCommand(ctx, bson.D{
		{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: showPrivileges},
	}).Raw()
	if err != nil {
		return nil, session.safeError(ctx, err, ErrVisibility)
	}
	doc, _ := response.Lookup("authInfo").DocumentOK()
	fields, valid := fieldsOf(doc)
	users, array := fields["authenticatedUsers"].ArrayOK()
	identities, arrayErr := users.Values()
	if !valid || !array || arrayErr != nil || len(identities) != 1 {
		return nil, ErrAuthentication
	}
	actor, _ := identities[0].DocumentOK()
	user, valid := fieldsOf(actor)
	name, _ := user["user"].StringValueOK()
	database, _ := user["db"].StringValueOK()
	if !valid || name != session.endpoint.Username || database != session.endpoint.AuthDatabase {
		return nil, ErrAuthentication
	}
	return fields, nil
}

func (session *session) verifyGrants(ctx context.Context, restore bool) error {
	info, err := session.status(ctx, true)
	if err != nil {
		return err
	}
	privileges, valid := info["authenticatedUserPrivileges"].ArrayOK()
	if !valid || !validGrants(privileges, session.endpoint.Database, restore) {
		return ErrVisibility
	}
	return nil
}

func validGrants(privileges bson.RawArray, database string, restore bool) bool {
	items, err := privileges.Values()
	if err != nil || !profiles.ValidMongoDBDatabase(database) {
		return false
	}
	required := []string{"find", "listCollections", "listIndexes"}
	if restore {
		required = []string{"insert", "listCollections", "createIndex"}
	}
	found := make(map[string]bool, len(required))
	var cluster, marker bool
	for _, item := range items {
		privilege, _ := item.DocumentOK()
		fields, valid := fieldsOf(privilege)
		resourceDoc, _ := fields["resource"].DocumentOK()
		resource, matching := fieldsOf(resourceDoc)
		actionArray, _ := fields["actions"].ArrayOK()
		actions, actionErr := actionArray.Values()
		if !valid || len(fields) != 2 || !matching || actionErr != nil || len(actions) == 0 {
			return false
		}
		db, dbOK := resource["db"].StringValueOK()
		collection, collOK := resource["collection"].StringValueOK()
		clusterResource, _ := resource["cluster"].BooleanOK()
		switch {
		case len(resource) == 1 && clusterResource:
			if !hasOnlyAction(actions, "getParameter") {
				return false
			}
			cluster = true
		case len(resource) == 2 && dbOK && collOK && db == markerDatabase && collection == markerCollection:
			if !hasOnlyAction(actions, "find") {
				return false
			}
			marker = true
		case len(resource) == 2 && dbOK && collOK && collection == "" && db == database:
			for _, action := range actions {
				value, ok := action.StringValueOK()
				if !ok || !slices.Contains(required, value) {
					return false
				}
				found[value] = true
			}
		default:
			return false
		}
	}
	return cluster && marker && len(found) == len(required)
}

func hasOnlyAction(actions []bson.RawValue, want string) bool {
	if len(actions) != 1 {
		return false
	}
	value, _ := actions[0].StringValueOK()
	return value == want
}
