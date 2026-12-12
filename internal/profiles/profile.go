package profiles

// Engine and Vendor identify the database independently of the connection form.
type Engine string
type Vendor string
type TLSMode string

const (
	EnginePostgreSQL Engine  = "postgresql"
	VendorPostgreSQL Vendor  = "postgresql"
	EngineMySQL      Engine  = "mysql"
	VendorOracle     Vendor  = "oracle"
	EngineMariaDB    Engine  = "mariadb"
	VendorMariaDB    Vendor  = "mariadb"
	EngineMongoDB    Engine  = "mongodb"
	VendorMongoDB    Vendor  = "mongodb"
	TLSVerifyFull    TLSMode = "verify-full"
	TLSLocalOnly     TLSMode = "local-only"
)

type Endpoint struct {
	Host         string  `json:"host"`
	Port         int     `json:"port"`
	Database     string  `json:"database"`
	Username     string  `json:"username"`
	TLSMode      TLSMode `json:"tlsMode"`
	CAPEM        string  `json:"caPem,omitempty"`
	AuthDatabase string  `json:"authDatabase,omitempty"`
}

type Details struct {
	Name     string   `json:"name"`
	Endpoint Endpoint `json:"endpoint"`
}

type Profile struct {
	ID        string  `json:"id"`
	Revision  int     `json:"revision"`
	Engine    Engine  `json:"engine"`
	Vendor    Vendor  `json:"vendor"`
	Details   Details `json:"details"`
	CreatedAt string  `json:"createdAt"`
	UpdatedAt string  `json:"updatedAt"`
}

type SaveInput struct {
	ID       string  `json:"id"`
	Revision int     `json:"revision"`
	Details  Details `json:"details"`
	Engine   Engine  `json:"engine,omitempty"`
	Vendor   Vendor  `json:"vendor,omitempty"`
}

type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type SaveResult struct {
	Profile *Profile     `json:"profile,omitempty"`
	Errors  []FieldError `json:"errors,omitempty"`
}

type ConnectionStatus string

const (
	ConnectionOK          ConnectionStatus = "connected"
	ConnectionInvalid     ConnectionStatus = "invalid"
	ConnectionAuth        ConnectionStatus = "authentication"
	ConnectionTLS         ConnectionStatus = "tls"
	ConnectionDatabase    ConnectionStatus = "database"
	ConnectionVersion     ConnectionStatus = "version"
	ConnectionIdentity    ConnectionStatus = "identity"
	ConnectionTimeout     ConnectionStatus = "timeout"
	ConnectionUnavailable ConnectionStatus = "unavailable"
	ConnectionBusy        ConnectionStatus = "busy"
)

type ConnectionResult struct {
	Status        ConnectionStatus `json:"status"`
	ServerVersion string           `json:"serverVersion,omitempty"`
	Errors        []FieldError     `json:"errors,omitempty"`
}
