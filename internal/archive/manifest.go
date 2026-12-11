package archive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	formatName      = "dbclutch"
	formatRevision  = 1
	payloadName     = "payload.gz"
	manifestName    = "manifest.json"
	payloadCodec    = "gzip"
	maxManifestSize = 64 << 10
	maxLabelSize    = 48
	basenameTime    = "20060102T150405Z"
)

var (
	ErrInvalid = errors.New("invalid dbclutch archive")
	ErrLimit   = errors.New("archive size limit exceeded")

	identifier   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,95}$`)
	exactVersion = regexp.MustCompile(`^[1-9][0-9]{0,8}(\.(0|[1-9][0-9]{0,8})){1,3}([-+][A-Za-z0-9][A-Za-z0-9._+~-]{0,103})?$`)
	fcvVersion   = regexp.MustCompile(`^[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})$`)
	charsetName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	collation    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$`)
)

type Source struct {
	Engine        string `json:"engine"`
	Vendor        string `json:"vendor"`
	Database      string `json:"database"`
	ServerVersion string `json:"serverVersion"`
	FCV           string `json:"fcv,omitempty"`
	Charset       string `json:"charset,omitempty"`
	Collation     string `json:"collation,omitempty"`
}

type Producer struct {
	BundleID       string `json:"bundleId"`
	DumpVersion    string `json:"dumpVersion"`
	RestoreVersion string `json:"restoreVersion"`
	DumpTool       string `json:"dumpTool"`
	FormatID       string `json:"formatId"`
}

type Metadata struct {
	ArchiveID       string    `json:"archiveId"`
	SourceProfileID string    `json:"sourceProfileId"`
	CreatedAtUTC    time.Time `json:"createdAtUTC"`
	Source          Source    `json:"source"`
	Producer        Producer  `json:"producer"`
}

type Payload struct {
	Entry           string `json:"entry"`
	Codec           string `json:"codec"`
	CompressedBytes uint64 `json:"compressedBytes"`
	DecodedBytes    uint64 `json:"decodedBytes"`
	SHA256          string `json:"sha256"`
}

type Manifest struct {
	Format   string `json:"format"`
	Revision int    `json:"revision"`
	Metadata
	Payload Payload `json:"payload"`
}

// Limits are operation-specific byte ceilings for the archive and its payload.
type Limits struct {
	MaxArchiveBytes    int64
	MaxCompressedBytes int64
	MaxDecodedBytes    int64
}

func (limits Limits) valid() bool {
	return limits.MaxArchiveBytes > 0 && limits.MaxCompressedBytes > 0 && limits.MaxDecodedBytes > 0
}

func validID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func validUTC(value time.Time) bool {
	// Re-emitting a verified timestamp must preserve its UTC spelling.
	return !value.IsZero() && value.Location() == time.UTC && value.Year() > 0 && value.Year() < 10000
}

func (metadata Metadata) valid() bool {
	source, producer := metadata.Source, metadata.Producer
	return validID(metadata.ArchiveID) && validID(metadata.SourceProfileID) && validUTC(metadata.CreatedAtUTC) &&
		identifier.MatchString(source.Engine) && identifier.MatchString(source.Vendor) &&
		validDatabase(source.Database) && exactVersion.MatchString(source.ServerVersion) &&
		(source.FCV == "" || fcvVersion.MatchString(source.FCV)) &&
		(source.Charset == "" || charsetName.MatchString(source.Charset)) &&
		(source.Collation == "" || collation.MatchString(source.Collation)) &&
		identifier.MatchString(producer.BundleID) && identifier.MatchString(producer.DumpTool) &&
		identifier.MatchString(producer.FormatID) && exactVersion.MatchString(producer.DumpVersion) &&
		exactVersion.MatchString(producer.RestoreVersion)
}

func validDatabase(name string) bool {
	return len(name) <= 255 && strings.TrimSpace(name) != "" && utf8.ValidString(name) &&
		!strings.ContainsAny(name, `:/\@`) && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || r == utf8.RuneError
	})
}

// Basename derives a portable managed filename from an archive's label, timestamp and ID.
func Basename(label string, createdAtUTC time.Time, archiveID string) (string, error) {
	if !validUTC(createdAtUTC) || !validID(archiveID) {
		return "", ErrInvalid
	}
	var name strings.Builder
	name.Grow(maxLabelSize)
	separator := false
	for _, letter := range label {
		if letter >= 'A' && letter <= 'Z' {
			letter += 'a' - 'A'
		}
		if (letter < 'a' || letter > 'z') && (letter < '0' || letter > '9') {
			separator = name.Len() > 0
			continue
		}
		if separator && name.Len()+1 < maxLabelSize {
			name.WriteByte('-')
		}
		separator = false
		name.WriteByte(byte(letter))
		if name.Len() == maxLabelSize {
			break
		}
	}
	if name.Len() == 0 {
		name.WriteString("database")
	}
	// The prefix prevents reserved Windows device names even with hostile labels.
	return "db-" + name.String() + "-" + createdAtUTC.Format(basenameTime) + "-" + archiveID + ".dbclutch", nil
}

func parseManifest(data []byte, limits Limits) (Manifest, error) {
	var manifest Manifest
	if len(data) > maxManifestSize || !utf8.Valid(data) {
		return manifest, ErrInvalid
	}
	fields, err := objectFields(data, []string{"format", "revision", "archiveId", "sourceProfileId", "createdAtUTC", "source", "producer", "payload"})
	if err != nil {
		return manifest, err
	}
	source, err := objectFields(fields["source"], []string{"engine", "vendor", "database", "serverVersion"}, "fcv", "charset", "collation")
	if err != nil {
		return manifest, err
	}
	if _, err := objectFields(fields["producer"], []string{"bundleId", "dumpVersion", "restoreVersion", "dumpTool", "formatId"}); err != nil {
		return manifest, err
	}
	if _, err := objectFields(fields["payload"], []string{"entry", "codec", "compressedBytes", "decodedBytes", "sha256"}); err != nil {
		return manifest, err
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Manifest{}, ErrInvalid
	}
	payload := manifest.Payload
	hash, err := hex.DecodeString(payload.SHA256)
	if manifest.Format != formatName || manifest.Revision != formatRevision || !manifest.Metadata.valid() ||
		!bytes.HasSuffix(fields["createdAtUTC"], []byte(`Z"`)) ||
		(source["fcv"] != nil && manifest.Source.FCV == "") ||
		(source["charset"] != nil && manifest.Source.Charset == "") ||
		(source["collation"] != nil && manifest.Source.Collation == "") ||
		payload.Entry != payloadName || payload.Codec != payloadCodec || payload.CompressedBytes == 0 ||
		err != nil || len(hash) != sha256.Size || hex.EncodeToString(hash) != payload.SHA256 {
		return Manifest{}, ErrInvalid
	}
	if payload.CompressedBytes > uint64(limits.MaxCompressedBytes) || payload.DecodedBytes > uint64(limits.MaxDecodedBytes) {
		return Manifest{}, ErrLimit
	}
	return manifest, nil
}

// A second schema check is needed because encoding/json accepts duplicate keys, case aliases and nulls.
func objectFields(data []byte, required []string, optional ...string) (map[string]json.RawMessage, error) {
	fields := make(map[string]json.RawMessage, len(required)+len(optional))
	for _, name := range required {
		fields[name] = nil
	}
	for _, name := range optional {
		fields[name] = nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrInvalid
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		name, ok := token.(string)
		if value, exists := fields[name]; !ok || !exists || value != nil {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return nil, ErrInvalid
		}
		fields[name] = value
	}
	for _, name := range required {
		if fields[name] == nil {
			return nil, ErrInvalid
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrInvalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	return fields, nil
}
