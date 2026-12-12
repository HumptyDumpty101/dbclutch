package profiles

import (
	"crypto/x509"
	"regexp"
	"strings"
)

// Limit names to an alphabet that remains literal in the native archive remap.
var mongoDBName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)

// ValidMongoDBDatabase excludes server metadata and the reserved identity namespace.
func ValidMongoDBDatabase(database string) bool {
	switch strings.ToLower(database) {
	case "admin", "config", "local", "dbclutch_meta":
		return false
	}
	return mongoDBName.MatchString(database)
}

// ValidateMongoDBEndpoint canonicalizes the address and explicit CA for the driver
// and native tools. Authentication and operation databases are specified separately.
func ValidateMongoDBEndpoint(endpoint *Endpoint) ([]FieldError, *x509.CertPool) {
	issues := validateAddress(endpoint)
	if !ValidMongoDBDatabase(endpoint.Database) {
		issues = append(issues, FieldError{"database", "Enter a non-system database name with 1 to 63 letters, digits, underscores or hyphens. Start with a letter, digit or underscore."})
	}
	if endpoint.AuthDatabase != "admin" && !ValidMongoDBDatabase(endpoint.AuthDatabase) {
		issues = append(issues, FieldError{"authDatabase", "Enter admin or a non-system authentication database name with 1 to 63 letters, digits, underscores or hyphens. Start with a letter, digit or underscore."})
	}
	if !username.MatchString(endpoint.Username) {
		issues = append(issues, FieldError{"username", "Use 1 to 63 letters, digits, underscores, periods, hyphens or @. Start with a letter, digit or underscore."})
	}
	return validateVerifiedTLS(endpoint, "MongoDB", issues)
}

// ValidMongoDBPassword checks the password shared by the driver and the native
// tool's quoted configuration value.
func ValidMongoDBPassword(password string) bool {
	return validPassword(password) && !strings.ContainsAny(password, "\r\n")
}
