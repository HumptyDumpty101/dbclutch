package profiles

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	maxProfileName   = 80
	maxHostLength    = 253
	maxPort          = 65535
	maxRevision      = 1<<31 - 1
	maxPasswordBytes = 4096
)

var (
	dnsLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	entityName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$`)
	username   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,62}$`)
)

func validateSave(input *SaveInput) []FieldError {
	input.Details.Name = strings.TrimSpace(input.Details.Name)
	if input.Engine == "" && input.Vendor == "" {
		input.Engine, input.Vendor = EnginePostgreSQL, VendorPostgreSQL
	}
	var issues []FieldError
	switch {
	case input.Engine == EnginePostgreSQL && input.Vendor == VendorPostgreSQL:
		issues = validateEndpoint(&input.Details.Endpoint)
	case input.Engine == EngineMySQL && input.Vendor == VendorOracle:
		issues, _ = validateMySQLEndpoint(&input.Details.Endpoint) // Saving needs only the canonical PEM.
	case input.Engine == EngineMariaDB && input.Vendor == VendorMariaDB:
		issues, _ = validateMariaDBEndpoint(&input.Details.Endpoint)
	case input.Engine == EngineMongoDB && input.Vendor == VendorMongoDB:
		issues, _ = ValidateMongoDBEndpoint(&input.Details.Endpoint)
	default:
		issues = append(issues, FieldError{"engine", "Choose a supported database engine."})
	}
	name := input.Details.Name
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxProfileName || strings.ContainsFunc(name, unicode.IsControl) {
		issues = append(issues, FieldError{"name", "Enter a connection name with 1 to 80 characters."})
	}
	if input.ID == "" {
		if input.Revision != 0 {
			issues = append(issues, FieldError{"profile", "Add a database or reopen the saved database."})
		}
	} else {
		id, err := uuid.Parse(input.ID)
		if err != nil || id.String() != input.ID || id.Version() != 4 || id.Variant() != uuid.RFC4122 ||
			input.Revision < 1 || input.Revision >= maxRevision {
			issues = append(issues, FieldError{"profile", "Reopen the saved database and try again."})
		}
	}
	return issues
}

func validateEndpoint(endpoint *Endpoint) []FieldError {
	issues := validateAddress(endpoint)
	if endpoint.AuthDatabase != "" {
		issues = append(issues, FieldError{"authDatabase", "Clear the MongoDB authentication database for a PostgreSQL connection."})
	}
	if !entityName.MatchString(endpoint.Database) {
		issues = append(issues, FieldError{"database", "Use 1 to 63 letters, digits, underscores, periods or hyphens. Start with a letter, digit or underscore."})
	}
	if !username.MatchString(endpoint.Username) {
		issues = append(issues, FieldError{"username", "Use 1 to 63 letters, digits, underscores, periods, hyphens or @. Start with a letter, digit or underscore."})
	}
	switch endpoint.TLSMode {
	case TLSVerifyFull:
	case TLSLocalOnly:
		address, ipError := netip.ParseAddr(endpoint.Host)
		if ipError != nil || address.Zone() != "" || !address.IsLoopback() {
			issues = append(issues, FieldError{"tlsMode", "Unencrypted connections require a loopback IP address such as 127.0.0.1 or ::1."})
		}
	default:
		issues = append(issues, FieldError{"tlsMode", "Choose a valid TLS setting."})
	}
	if endpoint.CAPEM != "" {
		issues = append(issues, FieldError{"caPem", "Clear the MySQL CA certificates for a PostgreSQL connection."})
	}
	return issues
}

func validateAddress(endpoint *Endpoint) []FieldError {
	var issues []FieldError
	host := strings.ToLower(strings.TrimSpace(endpoint.Host))
	address, ipError := netip.ParseAddr(host)
	switch {
	case ipError == nil && address.Zone() == "":
		endpoint.Host = address.String()
	case validDNSHost(host):
		endpoint.Host = host
	default:
		issues = append(issues, FieldError{"host", "Enter a DNS hostname or an IP address without a port."})
	}
	if endpoint.Port < 1 || endpoint.Port > maxPort {
		issues = append(issues, FieldError{"port", "Enter a whole-number port from 1 to 65535."})
	}
	return issues
}

func validDNSHost(host string) bool {
	if len(host) > maxHostLength {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	// An invalid dotted numeric address should not be sent to DNS.
	return strings.ContainsFunc(host, func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
}
