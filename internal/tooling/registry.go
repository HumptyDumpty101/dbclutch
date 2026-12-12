package tooling

import (
	"context"
	"errors"
	"runtime"
	"strconv"
	"strings"
)

type (
	Engine       string
	Vendor       string
	ServerFamily string
	Format       string
)

const (
	PostgreSQL          Engine       = "postgresql"
	PostgreSQLCommunity Vendor       = "postgresql"
	PostgreSQL17        ServerFamily = "postgresql-17"
	PostgreSQLCustom    Format       = "pg-custom"

	postgreSQLVersionFactor = 10000
)

var (
	ErrUnsupported = errors.New("unsupported database version or tool platform")
	ErrUnverified  = errors.New("bundled database tools are missing or unverified")
)

type Server struct {
	engine  Engine
	vendor  Vendor
	family  ServerFamily
	version string
	fcv     string
}

func (server Server) Engine() Engine  { return server.engine }
func (server Server) Vendor() Vendor  { return server.vendor }
func (server Server) Version() string { return server.version }
func (server Server) FCV() string     { return server.fcv }

// PostgreSQLServer identifies the supported PostgreSQL family and exact upstream version.
func PostgreSQLServer(number, banner string) (Server, error) {
	version, err := strconv.Atoi(number)
	if err != nil || strconv.Itoa(version) != number || version/postgreSQLVersionFactor != 17 ||
		!strings.HasPrefix(banner, "PostgreSQL ") {
		return Server{}, ErrUnsupported
	}
	exact := "17." + strconv.Itoa(version%postgreSQLVersionFactor)
	if !strings.HasPrefix(banner, "PostgreSQL "+exact+" ") {
		return Server{}, ErrUnsupported
	}
	return Server{engine: PostgreSQL, vendor: PostgreSQLCommunity, family: PostgreSQL17, version: exact}, nil
}

type Pair struct {
	root       string
	descriptor bundle
}

type Producer struct {
	BundleID       string
	DumpTool       string
	DumpVersion    string
	RestoreVersion string
	Format         Format
}

func (pair Pair) BundleID() string       { return pair.descriptor.id }
func (pair Pair) DumpTool() string       { return pair.descriptor.dump.name }
func (pair Pair) DumpVersion() string    { return pair.descriptor.dump.version }
func (pair Pair) RestoreVersion() string { return pair.descriptor.restore.version }
func (pair Pair) Format() Format         { return pair.descriptor.format }

// Banner versions identify the version printed by the executable rather than the source release.
func (pair Pair) DumpBannerVersion() string    { return pair.descriptor.dump.bannerVersion }
func (pair Pair) RestoreBannerVersion() string { return pair.descriptor.restore.bannerVersion }

type platform struct {
	os   string
	arch string
}

type executable struct {
	name          string
	path          string
	version       string
	bannerVersion string
	digest        string
	size          int64
}

type bundle struct {
	engine   Engine
	vendor   Vendor
	family   ServerFamily
	fcv      string
	platform platform
	id       string
	format   Format
	dump     executable
	restore  executable
}

// Bundle versions are tied to the proven bytes. A new build, including a new
// build of the same version, needs its own platform proof and pinned identity.
var bundles = [...]bundle{{
	engine:   PostgreSQL,
	vendor:   PostgreSQLCommunity,
	family:   PostgreSQL17,
	platform: platform{os: "darwin", arch: "amd64"},
	id:       "postgresql-17.12-darwin-amd64-dev",
	format:   PostgreSQLCustom,
	dump: executable{
		name: "pg_dump", path: "bin/pg_dump", version: "17.12", bannerVersion: "17.12", size: 6598064,
		digest: "bc30c95384c03b793d937eac07332acc8514e29ca5e93d7f8c1fd80d56443c61",
	},
	restore: executable{
		name: "pg_restore", path: "bin/pg_restore", version: "17.12", bannerVersion: "17.12", size: 6385112,
		digest: "45cdac7ac463f468e1ad80c5ba22273418b68c05f37fcecf5baaa3eeca9366af",
	},
}, oracleMySQLIntelBundle, mariaDBIntelBundle, mongoDBIntelBundle}

func selectBundle(server Server, native platform) (bundle, error) {
	var chosen bundle
	for _, entry := range bundles {
		if entry.engine != server.engine || entry.vendor != server.vendor || entry.family != server.family ||
			entry.fcv != server.fcv || entry.platform != native {
			continue
		}
		if chosen.id != "" {
			return bundle{}, ErrUnsupported
		}
		chosen = entry
	}
	if chosen.id == "" {
		return bundle{}, ErrUnsupported
	}
	return chosen, nil
}

// Resolve verifies both pinned tools in the trusted app installation for this native platform.
func Resolve(ctx context.Context, trustedRoot string, server Server) (Pair, error) {
	entry, err := selectBundle(server, platform{os: runtime.GOOS, arch: runtime.GOARCH})
	if err != nil {
		return Pair{}, err
	}
	pair := Pair{root: trustedRoot, descriptor: entry}
	if err := pair.verify(ctx, entry.dump, entry.restore); err != nil {
		return Pair{}, err
	}
	return pair, nil
}

// DumpPath rechecks the dump executable immediately before launch.
func (pair Pair) DumpPath(ctx context.Context) (string, error) {
	if err := pair.verify(ctx, pair.descriptor.dump); err != nil {
		return "", err
	}
	return nativePath(pair.root, pair.descriptor.dump.path), nil
}

// ResolvePostgreSQLRestore selects the native pair for a supported archive producer and server version.
func ResolvePostgreSQLRestore(ctx context.Context, trustedRoot string, engine Engine, vendor Vendor, version, fcv string, producer Producer) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	source, err := postgreSQLArchiveServer(engine, vendor, version, fcv)
	if err != nil {
		return Pair{}, err
	}
	entry, err := selectBundle(source, platform{os: runtime.GOOS, arch: runtime.GOARCH})
	if err != nil || !acceptsProducer(entry, producer) {
		return Pair{}, ErrUnsupported
	}
	return Pair{root: trustedRoot, descriptor: entry}, nil
}

func postgreSQLArchiveServer(engine Engine, vendor Vendor, version, fcv string) (Server, error) {
	major, patch, separated := strings.Cut(version, ".")
	minor, err := strconv.Atoi(patch)
	if engine != PostgreSQL || vendor != PostgreSQLCommunity || fcv != "" ||
		!separated || major != "17" || err != nil || minor < 0 ||
		minor >= postgreSQLVersionFactor || strconv.Itoa(minor) != patch {
		return Server{}, ErrUnsupported
	}
	return Server{engine: engine, vendor: vendor, family: PostgreSQL17, version: version}, nil
}

func acceptsProducer(target bundle, producer Producer) bool {
	for _, entry := range bundles {
		if entry.id == producer.BundleID && entry.engine == target.engine && entry.vendor == target.vendor &&
			entry.family == target.family && entry.fcv == target.fcv && entry.format == producer.Format &&
			entry.format == target.format && entry.dump.name == producer.DumpTool &&
			entry.dump.version == producer.DumpVersion && entry.restore.version == producer.RestoreVersion &&
			entry.dump.version == target.dump.version && entry.restore.version == target.restore.version {
			return true
		}
	}
	return false
}

// SupportsServer reports whether the native pair accepts the live server family.
func (pair Pair) SupportsServer(server Server) bool {
	entry := pair.descriptor
	return entry.id != "" && entry.engine == server.engine && entry.vendor == server.vendor &&
		entry.family == server.family && entry.fcv == server.fcv
}

// RestorePath rechecks the restore executable immediately before launch.
func (pair Pair) RestorePath(ctx context.Context) (string, error) {
	if err := pair.verify(ctx, pair.descriptor.restore); err != nil {
		return "", err
	}
	return nativePath(pair.root, pair.descriptor.restore.path), nil
}
