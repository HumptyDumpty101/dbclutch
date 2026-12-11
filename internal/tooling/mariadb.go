package tooling

import (
	"context"
	"regexp"
	"runtime"
	"strconv"
)

const (
	MariaDB          Engine       = "mariadb"
	MariaDBCommunity Vendor       = "mariadb"
	MariaDB114       ServerFamily = "mariadb-11.4"
	MariaDBSQL       Format       = "mariadb-sql"

	mariaDBToolRelease = "11.4.14"
	mariaDBToolBanner  = "11.4.14-MariaDB"
)

var mariaDBVersion = regexp.MustCompile(`^11\.4\.(0|[1-9][0-9]{0,4})-MariaDB(?:[-+][A-Za-z0-9.+~-]{1,96})?$`)

var mariaDBIntelBundle = bundle{
	engine:   MariaDB,
	vendor:   MariaDBCommunity,
	family:   MariaDB114,
	platform: platform{os: "darwin", arch: "amd64"},
	id:       "mariadb-11.4.14-darwin-amd64-dev",
	format:   MariaDBSQL,
	dump: executable{
		name: "mariadb-dump", path: "mariadb-11.4/bin/mariadb-dump", version: mariaDBToolRelease, bannerVersion: mariaDBToolBanner,
		size: 10940720, digest: "dbd9887a897c19514d41259a712e773d29e252ebc4cc325b801b0e41d0655741",
	},
	restore: executable{
		name: "mariadb", path: "mariadb-11.4/bin/mariadb", version: mariaDBToolRelease, bannerVersion: mariaDBToolBanner,
		size: 11169712, digest: "ca7b2efd0315e551c87f9568f52136dceafab45aa5dc98d0a90d322b62e326e8",
	},
}

// MariaDBServer identifies the supported family and preserves the exact version,
// including MariaDB's vendor marker and a package suffix when present.
func MariaDBServer(version string) (Server, error) {
	return mariaDBArchiveServer(MariaDB, MariaDBCommunity, version, "")
}

func mariaDBArchiveServer(engine Engine, vendor Vendor, version, fcv string) (Server, error) {
	if engine != MariaDB || vendor != MariaDBCommunity || fcv != "" {
		return Server{}, ErrUnsupported
	}
	parts := mariaDBVersion.FindStringSubmatch(version)
	if len(parts) == 0 {
		return Server{}, ErrUnsupported
	}
	if _, err := strconv.ParseUint(parts[1], 10, 16); err != nil {
		return Server{}, ErrUnsupported
	}
	return Server{engine: engine, vendor: vendor, family: MariaDB114, version: version}, nil
}

// ResolveMariaDBRestore selects the pinned MariaDB pair for a supported archive producer.
func ResolveMariaDBRestore(ctx context.Context, trustedRoot string, engine Engine, vendor Vendor, version, fcv string, producer Producer) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	source, err := mariaDBArchiveServer(engine, vendor, version, fcv)
	if err != nil {
		return Pair{}, err
	}
	entry, err := selectBundle(source, platform{os: runtime.GOOS, arch: runtime.GOARCH})
	if err != nil || !acceptsProducer(entry, producer) {
		return Pair{}, ErrUnsupported
	}
	return Pair{root: trustedRoot, descriptor: entry}, nil
}
