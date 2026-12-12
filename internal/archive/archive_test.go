package archive

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func exampleMetadata() Metadata {
	return Metadata{
		ArchiveID:       "603fbcc0-a294-4109-bd34-4ff5792f4331",
		SourceProfileID: "c7438535-a727-4fd3-8d72-d89f8658b770",
		CreatedAtUTC:    time.Date(2026, 12, 9, 5, 6, 7, 123, time.UTC),
		Source:          Source{Engine: "postgresql", Vendor: "postgresql", Database: "source_db", ServerVersion: "17.9", Charset: "UTF8", Collation: "C.UTF-8"},
		Producer:        Producer{BundleID: "postgresql-17.12", DumpVersion: "17.12", RestoreVersion: "17.12", DumpTool: "pg_dump", FormatID: "postgresql-custom"},
	}
}

func exampleLimits() Limits {
	return Limits{MaxArchiveBytes: 1 << 20, MaxCompressedBytes: 1 << 19, MaxDecodedBytes: 1 << 20}
}

func copyProducer(src io.Reader) func(context.Context, io.Writer) error {
	return func(_ context.Context, dst io.Writer) error {
		_, err := io.Copy(dst, src)
		return err
	}
}

func sampleArchive(t *testing.T, native []byte) ([]byte, Manifest) {
	t.Helper()
	var dst bytes.Buffer
	manifest, err := Write(t.Context(), &dst, exampleMetadata(), exampleLimits(), copyProducer(bytes.NewReader(native)))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	return dst.Bytes(), manifest
}

func TestRoundTrip(t *testing.T) {
	for _, native := range []string{"", strings.Repeat("PGDMP\x00\xff\n", 64<<10)} {
		data, want := sampleArchive(t, []byte(native))
		got, err := Verify(t.Context(), bytes.NewReader(data), int64(len(data)), exampleLimits())
		if err != nil || got != want || got.Payload.DecodedBytes != uint64(len(native)) {
			t.Fatalf("Verify = %+v, %v, want %+v", got, err, want)
		}
		container, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if len(container.File) != 2 || container.File[0].Name != "payload.gz" ||
			container.File[1].Name != "manifest.json" || container.File[0].Method != zip.Store ||
			container.File[1].Method != zip.Store {
			t.Fatal("unexpected ZIP members")
		}
		raw, err := container.File[0].Open()
		if err != nil {
			t.Fatal(err)
		}
		decoder, err := gzip.NewReader(raw)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := io.ReadAll(decoder)
		if err != nil || string(decoded) != native {
			t.Fatalf("decoded %d bytes, want %d: %v", len(decoded), len(native), err)
		}
		if err := errors.Join(decoder.Close(), raw.Close()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRoundTripMariaDBPackageVersion(t *testing.T) {
	metadata := exampleMetadata()
	metadata.Source = Source{Engine: "mariadb", Vendor: "mariadb", Database: "orders",
		ServerVersion: "11.4.14-MariaDB-ubu2404~fixture", Charset: "utf8mb4", Collation: "utf8mb4_unicode_ci"}
	metadata.Producer = Producer{BundleID: "mariadb-11.4.14-darwin-amd64-dev", FormatID: "mariadb-sql",
		DumpTool: "mariadb-dump", DumpVersion: "11.4.14", RestoreVersion: "11.4.14"}
	var file bytes.Buffer
	want, err := Write(t.Context(), &file, metadata, exampleLimits(), copyProducer(strings.NewReader("SELECT 1;\n")))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(t.Context(), bytes.NewReader(file.Bytes()), int64(file.Len()), exampleLimits())
	if err != nil || got != want || got.Source.ServerVersion != metadata.Source.ServerVersion {
		t.Fatal("the archive did not preserve the exact source version")
	}
}

func TestRoundTripMongoDBFCV(t *testing.T) {
	metadata := exampleMetadata()
	metadata.Source = Source{Engine: "mongodb", Vendor: "mongodb", Database: "source_db", ServerVersion: "8.0.38", FCV: "8.0"}
	metadata.Producer = Producer{BundleID: "mongodb-100.20.1-darwin-amd64-dev", FormatID: "mongo-archive",
		DumpTool: "mongodump", DumpVersion: "100.20.1", RestoreVersion: "100.20.1"}
	var file bytes.Buffer
	want, err := Write(t.Context(), &file, metadata, exampleLimits(), copyProducer(strings.NewReader("native stream")))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(t.Context(), bytes.NewReader(file.Bytes()), int64(file.Len()), exampleLimits())
	if err != nil || got != want || got.Source != metadata.Source || got.Producer != metadata.Producer {
		t.Fatal("archive did not preserve MongoDB server, FCV, and exact tool versions")
	}
}

func TestVerifiedPayloadReplay(t *testing.T) {
	for _, native := range []string{"", strings.Repeat("PGDMP\x00\xff\n", 64<<10)} {
		data, want := sampleArchive(t, []byte(native))
		verified, err := VerifyForReplay(t.Context(), bytes.NewReader(data), int64(len(data)), exampleLimits())
		if err != nil || verified.Manifest() != want {
			t.Fatalf("VerifyForReplay = %v", err)
		}
		reader, err := verified.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got, readErr := io.ReadAll(reader)
		if err := errors.Join(readErr, reader.Close()); err != nil || string(got) != native {
			t.Fatalf("decoded %d bytes, want %d: %v", len(got), len(native), err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		reader, err = verified.Open(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		got, readErr = io.ReadAll(reader)
		if err := errors.Join(readErr, reader.Close()); !errors.Is(err, context.Canceled) || len(got) != 0 {
			t.Fatalf("canceled replay returned %d bytes, %v", len(got), err)
		}
	}
}

func TestBasename(t *testing.T) {
	metadata := exampleMetadata()
	const suffix = "-20261209T050607Z-603fbcc0-a294-4109-bd34-4ff5792f4331.dbclutch"
	for _, tc := range []struct{ label, want string }{
		{"a / B: CON", "db-a-b-con"},
		{"NUL.", "db-nul"},
		{".. /\u0000", "db-database"},
		{strings.Repeat("A", 100), "db-" + strings.Repeat("a", maxLabelSize)},
	} {
		t.Run(tc.want, func(t *testing.T) {
			got, err := Basename(tc.label, metadata.CreatedAtUTC, metadata.ArchiveID)
			if err != nil || got != tc.want+suffix {
				t.Fatalf("Basename = %q, %v", got, err)
			}
		})
	}
	if _, err := Basename("database", metadata.CreatedAtUTC, "../unsafe"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsafe ID: %v", err)
	}
	if _, err := Basename("database", metadata.CreatedAtUTC.In(time.FixedZone("offset", 3600)), metadata.ArchiveID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-UTC time: %v", err)
	}
}

type brokenWriter struct {
	err error
}

func (writer brokenWriter) Write([]byte) (int, error) { return 0, writer.err }

func TestWriteFailures(t *testing.T) {
	failure := errors.New("injected failure")
	sourceBytes := make([]byte, 256<<10)
	random := rand.New(rand.NewSource(42))
	if _, err := random.Read(sourceBytes); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		limit   func(*Limits)
		dst     io.Writer
		src     io.Reader
		wantErr error
	}{
		{name: "decoded limit", limit: func(l *Limits) { l.MaxDecodedBytes = 1 }, wantErr: ErrLimit},
		{name: "compressed limit", limit: func(l *Limits) { l.MaxCompressedBytes = 10 }, wantErr: ErrLimit},
		{name: "archive limit", limit: func(l *Limits) { l.MaxArchiveBytes = 1 }, wantErr: ErrLimit},
		{name: "source read failure", src: io.MultiReader(strings.NewReader("native prefix"), iotest.ErrReader(failure)), wantErr: failure},
		{name: "destination write failure", dst: brokenWriter{failure}, wantErr: failure},
		{name: "final flush failure", src: strings.NewReader("small dump"), dst: brokenWriter{failure}, wantErr: failure},
		{name: "destination short write", dst: brokenWriter{}, wantErr: io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := exampleLimits()
			if tc.limit != nil {
				tc.limit(&limits)
			}
			dst := tc.dst
			if dst == nil {
				dst = io.Discard
			}
			src := tc.src
			if src == nil {
				src = bytes.NewReader(sourceBytes)
			}
			manifest, err := Write(t.Context(), dst, exampleMetadata(), limits, copyProducer(src))
			if !errors.Is(err, tc.wantErr) || manifest != (Manifest{}) {
				t.Fatalf("Write = %+v, %v, want %v", manifest, err, tc.wantErr)
			}
		})
	}
}

func TestCancelProducerAndAbortZip(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	var dst bytes.Buffer
	go func() {
		_, err := Write(ctx, &dst, exampleMetadata(), exampleLimits(), func(ctx context.Context, out io.Writer) error {
			defer close(stopped)
			if _, err := io.WriteString(out, "native prefix"); err != nil {
				return err
			}
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
		result <- err
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("ended before starting: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("producer failed to start")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Write = %v, want cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("archive did not unblock after cancellation")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("archive returned before the producer finished")
	}
	if _, err := zip.NewReader(bytes.NewReader(dst.Bytes()), int64(dst.Len())); err == nil {
		t.Fatal("canceled archive got a ZIP directory")
	}
}

func fixtureManifest(t *testing.T, gzipData []byte, decodedBytes uint64) []byte {
	t.Helper()
	digest := sha256.Sum256(gzipData)
	manifest := Manifest{
		Format: formatName, Revision: formatRevision, Metadata: exampleMetadata(),
		Payload: Payload{
			Entry: payloadName, Codec: payloadCodec, CompressedBytes: uint64(len(gzipData)),
			DecodedBytes: decodedBytes, SHA256: hex.EncodeToString(digest[:]),
		},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func fixtureGzip(t *testing.T, native string) []byte {
	t.Helper()
	var out bytes.Buffer
	encoder := gzip.NewWriter(&out)
	if _, err := io.WriteString(encoder, native); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type fixtureMember struct {
	name   string
	method uint16
	data   []byte
}

func fixtureZIP(t *testing.T, members ...fixtureMember) []byte {
	t.Helper()
	var out bytes.Buffer
	container := zip.NewWriter(&out)
	for _, member := range members {
		writer, err := container.CreateHeader(&zip.FileHeader{Name: member.name, Method: member.method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := container.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestVerifyManifest(t *testing.T) {
	native := "PGDMP"
	compressed := fixtureGzip(t, native)
	data := fixtureManifest(t, compressed, uint64(len(native)))
	for _, tc := range []struct {
		name, old, replacement string
		wantErr                error
	}{
		{"supported optional metadata", `"charset":"UTF8"`, `"fcv":"8.0","charset":"UTF8"`, nil},
		{"duplicate field", `"revision":1`, `"revision":1,"revision":1`, ErrInvalid},
		{"unknown field", `"database":"source_db"`, `"database":"source_db","endpoint":"192.0.2.1"`, ErrInvalid},
		{"case variant", `"database":`, `"Database":`, ErrInvalid},
		{"missing field", `"dumpTool":"pg_dump",`, "", ErrInvalid},
		{"bad ID version", "603fbcc0-a294-4109-bd34-4ff5792f4331", "603fbcc0-a294-1109-bd34-4ff5792f4331", ErrInvalid},
		{"bad revision", `"revision":1`, `"revision":2`, ErrInvalid},
		{"non UTC timestamp", ".000000123Z", ".000000123+00:00", ErrInvalid},
		{"element type", `"decodedBytes":5`, `"decodedBytes":"5"`, ErrInvalid},
		{"null number", `"decodedBytes":5`, `"decodedBytes":null`, ErrInvalid},
		{"overflow number", `"decodedBytes":5`, `"decodedBytes":18446744073709551616`, ErrInvalid},
		{"non-decimal number", `"decodedBytes":5`, `"decodedBytes":5e0`, ErrInvalid},
		{"invalid UTF-8", "source_db", "\xff", ErrInvalid},
		{"invalid surrogate", "source_db", `\ud800`, ErrInvalid},
		{"empty FCV", `"charset":"UTF8"`, `"fcv":"","charset":"UTF8"`, ErrInvalid},
		{"URL in database", "source_db", "postgres://user:pw@host/db", ErrInvalid},
		{"trailing value", `"revision":1`, `"revision":1`, ErrInvalid},
		{"oversized manifest", "source_db", strings.Repeat("x", maxManifestSize), ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edited := strings.Replace(string(data), tc.old, tc.replacement, 1)
			if tc.name == "trailing value" {
				edited += "{}"
			}
			contents := fixtureZIP(t, fixtureMember{payloadName, zip.Store, compressed}, fixtureMember{manifestName, zip.Store, []byte(edited)})
			_, err := Verify(t.Context(), bytes.NewReader(contents), int64(len(contents)), exampleLimits())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyPayload(t *testing.T) {
	native := "native payload"
	good := fixtureGzip(t, native)
	badCRC := bytes.Clone(good)
	badCRC[len(badCRC)-8] ^= 1
	for _, tc := range []struct {
		name       string
		data       []byte
		nativeSize int
		badDigest  bool
		badSize    bool
		limit      func(*Limits)
		wantErr    error
	}{
		{name: "gzip checksum", data: badCRC, nativeSize: len(native), wantErr: ErrInvalid},
		{name: "truncated gzip", data: good[:len(good)-1], nativeSize: len(native), wantErr: ErrInvalid},
		{name: "trailing gzip bytes", data: append(bytes.Clone(good), 0), nativeSize: len(native), wantErr: ErrInvalid},
		{name: "concatenated gzip members", data: append(bytes.Clone(good), good...), nativeSize: 2 * len(native), wantErr: ErrInvalid},
		{name: "decoded data too large", data: good, nativeSize: len(native) - 1, wantErr: ErrInvalid},
		{name: "decoded data too short", data: good, nativeSize: len(native) + 1, wantErr: ErrInvalid},
		{name: "compressed length", data: good, nativeSize: len(native), badSize: true, wantErr: ErrInvalid},
		{name: "compressed SHA-256", data: good, nativeSize: len(native), badDigest: true, wantErr: ErrInvalid},
		{name: "decoded policy limit", data: good, nativeSize: len(native), limit: func(l *Limits) { l.MaxDecodedBytes = 1 }, wantErr: ErrLimit},
		{name: "compressed policy limit", data: good, nativeSize: len(native), limit: func(l *Limits) { l.MaxCompressedBytes = 1 }, wantErr: ErrLimit},
		{name: "archive policy limit", data: good, nativeSize: len(native), limit: func(l *Limits) { l.MaxArchiveBytes = 1 }, wantErr: ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := exampleLimits()
			if tc.limit != nil {
				tc.limit(&limits)
			}
			data := fixtureManifest(t, tc.data, uint64(tc.nativeSize))
			if tc.badDigest {
				digest := sha256.Sum256(tc.data)
				data = bytes.Replace(data, []byte(hex.EncodeToString(digest[:])), []byte(strings.Repeat("0", sha256.Size*2)), 1)
			}
			if tc.badSize {
				var manifest Manifest
				if err := json.Unmarshal(data, &manifest); err != nil {
					t.Fatal(err)
				}
				manifest.Payload.CompressedBytes++
				var err error
				data, err = json.Marshal(manifest)
				if err != nil {
					t.Fatal(err)
				}
			}
			contents := fixtureZIP(t, fixtureMember{payloadName, zip.Store, tc.data}, fixtureMember{manifestName, zip.Store, data})
			verified, err := VerifyForReplay(t.Context(), bytes.NewReader(contents), int64(len(contents)), limits)
			if verified != nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyForReplay = %v, want %v and no replay handle", err, tc.wantErr)
			}
		})
	}
}
