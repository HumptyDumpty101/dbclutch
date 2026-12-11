package tooling

import (
	"context"
	"runtime"
	"strconv"
	"strings"
)

const (
	MySQL       Engine       = "mysql"
	OracleMySQL Vendor       = "oracle"
	MySQL84     ServerFamily = "mysql-8.4"
	MySQLSQL    Format       = "mysql-sql"

	mysqlCommunity        = "MySQL Community Server - GPL"
	mysqlEnterprise       = "MySQL Enterprise Server - Commercial"
	mysqlCommercialSuffix = "-commercial"
	mysqlToolRelease      = "8.4.13.1"
	mysqlToolBanner       = "8.4.13"
)

var oracleMySQLIntelBundle = bundle{
	engine:   MySQL,
	vendor:   OracleMySQL,
	family:   MySQL84,
	platform: platform{os: "darwin", arch: "amd64"},
	id:       "mysql-8.4.13.1-darwin-amd64-dev",
	format:   MySQLSQL,
	dump: executable{
		name: "mysqldump", path: "mysql-8.4/bin/mysqldump", version: mysqlToolRelease, bannerVersion: mysqlToolBanner,
		size: 13599600, digest: "2739604cfbd225fd4a3216c963085b5ef4ca4980ab6972c253aad719370e140e",
	},
	restore: executable{
		name: "mysql", path: "mysql-8.4/bin/mysql", version: mysqlToolRelease, bannerVersion: mysqlToolBanner,
		size: 13805968, digest: "518f5390a7e33aa79e7e9b8fa7eac6b42630d863180288ad4416281832ae089f",
	},
}

// OracleMySQLServer checks the server's exact version and stock vendor comment.
func OracleMySQLServer(version, comment string) (Server, error) {
	_, commercial := strings.CutSuffix(version, mysqlCommercialSuffix)
	if (comment != mysqlCommunity || commercial) && (comment != mysqlEnterprise || !commercial) {
		return Server{}, ErrUnsupported
	}
	return mysqlArchiveServer(MySQL, OracleMySQL, version, "")
}

func mysqlArchiveServer(engine Engine, vendor Vendor, version, fcv string) (Server, error) {
	versionNumber, _ := strings.CutSuffix(version, mysqlCommercialSuffix)
	patch, hasFamily := strings.CutPrefix(versionNumber, "8.4.")
	number, err := strconv.ParseUint(patch, 10, 16)
	if engine != MySQL || vendor != OracleMySQL || fcv != "" || !hasFamily || err != nil || strconv.FormatUint(number, 10) != patch {
		return Server{}, ErrUnsupported
	}
	return Server{engine: MySQL, vendor: OracleMySQL, family: MySQL84, version: version}, nil
}

// ResolveMySQLRestore selects the pinned Oracle pair for a supported archive producer and server version.
func ResolveMySQLRestore(ctx context.Context, trustedRoot string, engine Engine, vendor Vendor, version, fcv string, producer Producer) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	source, err := mysqlArchiveServer(engine, vendor, version, fcv)
	if err != nil {
		return Pair{}, err
	}
	entry, err := selectBundle(source, platform{os: runtime.GOOS, arch: runtime.GOARCH})
	if err != nil || !acceptsProducer(entry, producer) {
		return Pair{}, ErrUnsupported
	}
	return Pair{root: trustedRoot, descriptor: entry}, nil
}
