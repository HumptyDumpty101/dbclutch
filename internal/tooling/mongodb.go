package tooling

import (
	"context"
	"regexp"
	"runtime"
	"strconv"
)

const (
	MongoDB          Engine       = "mongodb"
	MongoDBCommunity Vendor       = "mongodb"
	MongoDB80        ServerFamily = "mongodb-8.0"
	MongoDBArchive   Format       = "mongo-archive"

	mongoDBFCV         = "8.0"
	mongoDBToolRelease = "100.20.1"
)

var mongoDBVersion = regexp.MustCompile(`^8\.0\.(0|[1-9][0-9]{0,4})$`)

// These bytes are the verified Intel pair from the vendor's 100.20.1 ZIP.
var mongoDBIntelBundle = bundle{
	engine:   MongoDB,
	vendor:   MongoDBCommunity,
	family:   MongoDB80,
	fcv:      mongoDBFCV,
	platform: platform{os: "darwin", arch: "amd64"},
	id:       "mongodb-100.20.1-darwin-amd64-dev",
	format:   MongoDBArchive,
	dump: executable{
		name: "mongodump", path: "mongodb-100.20.1/bin/mongodump", version: mongoDBToolRelease, bannerVersion: mongoDBToolRelease,
		size: 21566624, digest: "e6dd6b6d7737d0a2c5a97a73cc35a62f6f7cf1fc6e38cdc489dab4ee0fbe231a",
	},
	restore: executable{
		name: "mongorestore", path: "mongodb-100.20.1/bin/mongorestore", version: mongoDBToolRelease, bannerVersion: mongoDBToolRelease,
		size: 21928608, digest: "bbc06382bf1f1c8ea2b71e1eca741ee0e154088930b88e8b92c03db811aa7c31",
	},
}

// MongoDBServer identifies the supported server family after the caller verifies
// the live FCV document has its stable shape with no transition fields.
func MongoDBServer(version, fcv string) (Server, error) {
	if fcv != mongoDBFCV {
		return Server{}, ErrUnsupported
	}
	parts := mongoDBVersion.FindStringSubmatch(version)
	if len(parts) == 0 {
		return Server{}, ErrUnsupported
	}
	if _, err := strconv.ParseUint(parts[1], 10, 16); err != nil {
		return Server{}, ErrUnsupported
	}
	return Server{engine: MongoDB, vendor: MongoDBCommunity, family: MongoDB80, version: version, fcv: fcv}, nil
}

// ResolveMongoDBRestore selects a native pair for the exact approved archive producer.
func ResolveMongoDBRestore(ctx context.Context, trustedRoot string, engine Engine, vendor Vendor, version, fcv string, producer Producer) (Pair, error) {
	if err := ctx.Err(); err != nil {
		return Pair{}, err
	}
	if engine != MongoDB || vendor != MongoDBCommunity {
		return Pair{}, ErrUnsupported
	}
	source, err := MongoDBServer(version, fcv)
	if err != nil {
		return Pair{}, err
	}
	entry, err := selectBundle(source, platform{os: runtime.GOOS, arch: runtime.GOARCH})
	if err != nil || !acceptsProducer(entry, producer) {
		return Pair{}, ErrUnsupported
	}
	return Pair{root: trustedRoot, descriptor: entry}, nil
}
