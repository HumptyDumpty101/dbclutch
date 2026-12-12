package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"testing"
)

func TestVerifyEntryLayout(t *testing.T) {
	good, _ := sampleArchive(t, []byte("native dump"))
	layout, err := zipLayout(bytes.NewReader(good), uint64(len(good)))
	if err != nil {
		t.Fatal(err)
	}
	directoryEnd := len(good) - endSize
	directory := int(u32(good[directoryEnd+16:]))
	secondCentral := directory + centralHeaderSize + len(payloadName)
	payloadDescriptor := int(layout[0].dataOffset + layout[0].length)
	manifestDescriptor := int(layout[1].dataOffset + layout[1].length)
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"EOCD count", func(in []byte) []byte {
			binary.LittleEndian.PutUint16(in[directoryEnd+8:], 3)
			binary.LittleEndian.PutUint16(in[directoryEnd+10:], 3)
			return in
		}},
		{"oversized directory", func(in []byte) []byte {
			binary.LittleEndian.PutUint32(in[directoryEnd+12:], 1<<30)
			return in
		}},
		{"trailing bytes", func(in []byte) []byte { return append(in, 0) }},
		{"leading bytes", func(in []byte) []byte { return append([]byte{0}, in...) }},
		{"truncated EOCD", func(in []byte) []byte { return in[:len(in)-1] }},
		{"invalid local spelling", func(in []byte) []byte { in[localHeaderSize] = 'X'; return in }},
		{"local method mismatch", func(in []byte) []byte { binary.LittleEndian.PutUint16(in[8:], zip.Deflate); return in }},
		{"local CRC mismatch", func(in []byte) []byte { in[14] = 1; return in }},
		{"central flag mismatch", func(in []byte) []byte { in[directory+8] |= 1; return in }},
		{"central disk number", func(in []byte) []byte { in[directory+34] = 1; return in }},
		{"central symlink", func(in []byte) []byte {
			binary.LittleEndian.PutUint16(in[directory+4:], 3<<8|20)
			binary.LittleEndian.PutUint32(in[directory+38:], 0120777<<16)
			return in
		}},
		{"overlapping entries", func(in []byte) []byte {
			binary.LittleEndian.PutUint32(in[secondCentral+42:], 0)
			return in
		}},
		{"overlapping directory", func(in []byte) []byte {
			binary.LittleEndian.PutUint32(in[directory+20:], uint32(directory))
			binary.LittleEndian.PutUint32(in[directory+24:], uint32(directory))
			return in
		}},
		{"descriptor CRC mismatch", func(in []byte) []byte { in[payloadDescriptor+4] ^= 1; return in }},
		{"descriptor size mismatch", func(in []byte) []byte { in[payloadDescriptor+8] ^= 1; return in }},
		{"truncated descriptor", func(in []byte) []byte {
			in = append(in[:directory-1], in[directory:]...)
			binary.LittleEndian.PutUint32(in[directoryEnd-1+16:], uint32(directory-1))
			return in
		}},
		{"payload ZIP CRC mismatch", func(in []byte) []byte {
			in[payloadDescriptor+4] ^= 1
			in[directory+16] ^= 1
			return in
		}},
		{"manifest ZIP CRC mismatch", func(in []byte) []byte {
			in[manifestDescriptor+4] ^= 1
			in[secondCentral+16] ^= 1
			return in
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.mutate(bytes.Clone(good))
			_, err := Verify(t.Context(), bytes.NewReader(input), int64(len(input)), exampleLimits())
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Verify = %v, want invalid archive", err)
			}
		})
	}
}

func TestVerifyEntrySet(t *testing.T) {
	compressed := fixtureGzip(t, "dump")
	payload := fixtureMember{payloadName, zip.Store, compressed}
	manifest := fixtureMember{manifestName, zip.Store, fixtureManifest(t, compressed, 4)}
	for _, tc := range []struct {
		name    string
		members []fixtureMember
	}{
		{"missing member", []fixtureMember{payload}},
		{"unknown member", []fixtureMember{payload, {"secret.txt", zip.Store, nil}}},
		{"nested member", []fixtureMember{{"nested/payload.gz", zip.Store, compressed}, manifest}},
		{"traversal member", []fixtureMember{{"../payload.gz", zip.Store, compressed}, manifest}},
		{"duplicate members", []fixtureMember{payload, payload}},
		{"extra member", []fixtureMember{payload, manifest, {"extra", zip.Store, nil}}},
		{"non-stored member", []fixtureMember{{payload.name, zip.Deflate, payload.data}, manifest}},
		{"out of order", []fixtureMember{manifest, payload}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fixtureZIP(t, tc.members...)
			_, err := Verify(t.Context(), bytes.NewReader(input), int64(len(input)), exampleLimits())
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Verify = %v, want invalid archive", err)
			}
		})
	}
}

func TestVerifyStoredEntriesWithoutDescriptors(t *testing.T) {
	payload := fixtureGzip(t, "dump")
	manifest := fixtureManifest(t, payload, 4)
	for _, validCRC := range []bool{true, false} {
		var out bytes.Buffer
		writer := zip.NewWriter(&out)
		for _, member := range []fixtureMember{{payloadName, zip.Store, payload}, {manifestName, zip.Store, manifest}} {
			length, crc := uint64(len(member.data)), crc32.ChecksumIEEE(member.data)
			if !validCRC && member.name == payloadName {
				crc = 0
			}
			entry, err := writer.CreateRaw(&zip.FileHeader{
				Name: member.name, Method: zip.Store, ReaderVersion: 20,
				CompressedSize64: length, UncompressedSize64: length, CRC32: crc,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := entry.Write(member.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(t.Context(), bytes.NewReader(out.Bytes()), int64(out.Len()), exampleLimits()); (err == nil) != validCRC {
			t.Fatalf("valid CRC %v, Verify = %v", validCRC, err)
		}
	}
}

type readAtFunc func([]byte, int64) (int, error)

func (reader readAtFunc) ReadAt(p []byte, off int64) (int, error) { return reader(p, off) }

func TestVerifyReadErrorAndCancellation(t *testing.T) {
	input, _ := sampleArchive(t, []byte("native dump"))
	reader := bytes.NewReader(input)
	layout, err := zipLayout(reader, uint64(len(input)))
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("injected read failure")
	injected := readAtFunc(func(p []byte, offset int64) (int, error) {
		if uint64(offset) == layout[0].dataOffset {
			return 0, failure
		}
		return reader.ReadAt(p, offset)
	})
	if _, err := Verify(t.Context(), injected, int64(len(input)), exampleLimits()); !errors.Is(err, failure) {
		t.Fatalf("Verify = %v, want read failure", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceled := readAtFunc(func(p []byte, offset int64) (int, error) {
		if uint64(offset) == layout[0].dataOffset {
			cancel()
		}
		return reader.ReadAt(p, offset)
	})
	if _, err := Verify(ctx, canceled, int64(len(input)), exampleLimits()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify = %v, want cancellation", err)
	}
}

// Virtual ZIP64 keeps both sides of the large payload without allocating it.
type virtualZIP struct {
	size                     int64
	payloadStart, payloadEnd int64
	prefix, suffix           bytes.Buffer
}

func (archive *virtualZIP) Write(data []byte) (int, error) {
	nextOffset := archive.size + int64(len(data))
	if archive.size < archive.payloadStart {
		prefixLength := min(int64(len(data)), archive.payloadStart-archive.size)
		if _, err := archive.prefix.Write(data[:prefixLength]); err != nil {
			return 0, err
		}
	}
	if nextOffset > archive.payloadEnd {
		suffixStart := max(archive.payloadEnd-archive.size, 0)
		if _, err := archive.suffix.Write(data[suffixStart:]); err != nil {
			return 0, err
		}
	}
	archive.size = nextOffset
	return len(data), nil
}

func (archive *virtualZIP) ReadAt(p []byte, offset int64) (int, error) {
	switch {
	case offset < archive.payloadStart:
		return bytes.NewReader(archive.prefix.Bytes()).ReadAt(p, offset)
	case offset >= archive.payloadEnd:
		return bytes.NewReader(archive.suffix.Bytes()).ReadAt(p, offset-archive.payloadEnd)
	default:
		return 0, errors.New("ZIP framing read inside payload")
	}
}

func TestZIP64Framing(t *testing.T) {
	const payloadOverhead = uint64(localHeaderSize + len(payloadName) + descriptor32Size)
	const manifestSpan = uint64(localHeaderSize + len(manifestName) + len("{}") + descriptor32Size)
	for _, tc := range []struct {
		name          string
		payloadLength uint64
	}{
		{"directory offset at MaxUint32", max32 - payloadOverhead - manifestSpan},
		{"local offset at MaxUint32", max32 - payloadOverhead},
		{"size at MaxUint32", max32},
		{"size above MaxUint32", max32 + 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWriterZIP64Framing(t, tc.payloadLength)
		})
	}
}

func checkWriterZIP64Framing(t *testing.T, payloadLength uint64) {
	t.Helper()
	const payloadStart = localHeaderSize + len(payloadName)
	target := &virtualZIP{payloadStart: int64(payloadStart), payloadEnd: int64(payloadStart) + int64(payloadLength)}
	container := zip.NewWriter(target)
	writer, err := container.CreateRaw(&zip.FileHeader{
		Name: payloadName, Method: zip.Store, Flags: descriptorFlag, ReaderVersion: 20,
		CompressedSize64: payloadLength, UncompressedSize64: payloadLength,
	})
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for remaining := payloadLength; remaining > 0; {
		size := min(remaining, uint64(len(chunk)))
		if _, err := writer.Write(chunk[:size]); err != nil {
			t.Fatal(err)
		}
		remaining -= size
	}
	writer, err = container.CreateHeader(&zip.FileHeader{Name: manifestName, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := container.Close(); err != nil {
		t.Fatal(err)
	}
	size := uint64(target.size)
	entries, err := zipLayout(target, size)
	if err != nil || entries[0].length != payloadLength || entries[0].dataOffset != uint64(payloadStart) ||
		entries[1].length != 2 {
		t.Fatalf("zipLayout = %+v, %v", entries, err)
	}
	suffix := target.suffix.Bytes()
	for _, tc := range []struct {
		name   string
		offset int
	}{
		{"invalid ZIP64 EOCD locator offset", len(suffix) - endSize - locator64Size + 8},
		{"invalid ZIP64 counts", len(suffix) - endSize - locator64Size - end64Size + 24},
		{"invalid ZIP64 directory offset", len(suffix) - endSize - locator64Size - end64Size + 48},
		{"invalid descriptor size", 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix[tc.offset] ^= 1
			t.Cleanup(func() { suffix[tc.offset] ^= 1 })
			if _, err := zipLayout(target, size); !errors.Is(err, ErrInvalid) {
				t.Fatalf("zipLayout = %v, want invalid archive", err)
			}
		})
	}
}

func TestZIP64CentralRecord(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		size32, offset32       uint32
		extra                  []uint64
		wantLength, wantOffset uint64
		invalid                bool
	}{
		{name: "Go 1.26 large payload", size32: max32, extra: []uint64{max32 + 1, max32 + 1, 0}, wantLength: max32 + 1},
		{name: "Go 1.27 large payload", size32: max32, extra: []uint64{max32 + 1, max32 + 1}, wantLength: max32 + 1},
		{name: "Go 1.26 exact size", size32: max32, extra: []uint64{max32, max32, 0}, wantLength: max32},
		{name: "Go 1.27 exact size", size32: max32, extra: []uint64{max32, max32}, wantLength: max32},
		{name: "Go 1.26 late manifest", size32: max32, offset32: max32, extra: []uint64{2, 2, max32}, wantLength: 2, wantOffset: max32},
		{name: "Go 1.27 late manifest", size32: 2, offset32: max32, extra: []uint64{max32}, wantLength: 2, wantOffset: max32},
		{name: "conflicting offset", size32: max32, extra: []uint64{max32, max32, 1}, invalid: true},
		{name: "conflicting sizes", size32: max32, extra: []uint64{max32, max32 + 1, 0}, invalid: true},
		{name: "missing size", size32: max32, extra: []uint64{max32}, invalid: true},
		{name: "missing offset", size32: max32, offset32: max32, extra: []uint64{max32, max32}, invalid: true},
		{name: "extra value", size32: max32, extra: []uint64{max32, max32, 0, 0}, invalid: true},
		{name: "redundant offset on small early entry", size32: max32, extra: []uint64{2, 2, 0}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := payloadName
			if tc.offset32 == max32 {
				name = manifestName
			}
			header := make([]byte, centralHeaderSize)
			binary.LittleEndian.PutUint32(header, centralSignature)
			binary.LittleEndian.PutUint32(header[20:], tc.size32)
			binary.LittleEndian.PutUint32(header[24:], tc.size32)
			binary.LittleEndian.PutUint16(header[28:], uint16(len(name)))
			extraSize := uint16(zip64ExtraHeader + len(tc.extra)*8)
			binary.LittleEndian.PutUint16(header[30:], extraSize)
			binary.LittleEndian.PutUint32(header[42:], tc.offset32)
			data := append(header, name...)
			data = binary.LittleEndian.AppendUint16(data, zip64ExtraID)
			data = binary.LittleEndian.AppendUint16(data, extraSize-zip64ExtraHeader)
			for _, value := range tc.extra {
				data = binary.LittleEndian.AppendUint64(data, value)
			}
			record, tail, err := centralRecord(data, name)
			if tc.invalid {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("centralRecord = %v, want invalid archive", err)
				}
			} else if err != nil || len(tail) != 0 || record.length != tc.wantLength || record.localOffset != tc.wantOffset {
				t.Fatalf("centralRecord = %+v, %d remaining bytes, %v", record, len(tail), err)
			}
		})
	}
}

func TestZIP64Descriptor(t *testing.T) {
	const crc = 0x12345678
	for _, tc := range []struct {
		name   string
		length uint64
		width  int
		flip   int
		valid  bool
	}{
		{"exact size in Go 1.26", max32, descriptor64Size, -1, true},
		{"exact size in Go 1.27", max32, descriptor32Size, -1, true},
		{"small length in wide descriptor", max32 - 1, descriptor64Size, -1, false},
		{"large length in narrow descriptor", max32 + 1, descriptor32Size, -1, false},
		{"exact size with bad signature", max32, descriptor32Size, 0, false},
		{"exact size with bad CRC", max32, descriptor32Size, 4, false},
		{"exact size with bad compressed length", max32, descriptor64Size, 12, false},
		{"exact size with bad stored length", max32, descriptor64Size, 20, false},
		{"exact size with nonstandard width", max32, descriptor64Size - 1, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data [descriptor64Size]byte
			binary.LittleEndian.PutUint32(data[:], descriptorMarker)
			binary.LittleEndian.PutUint32(data[4:], crc)
			if tc.width == descriptor32Size {
				binary.LittleEndian.PutUint32(data[8:], uint32(tc.length))
				binary.LittleEndian.PutUint32(data[12:], uint32(tc.length))
			} else {
				binary.LittleEndian.PutUint64(data[8:], tc.length)
				binary.LittleEndian.PutUint64(data[16:], tc.length)
			}
			if tc.flip >= 0 {
				data[tc.flip] ^= 1
			}
			record := zipRecord{zipEntry: zipEntry{length: tc.length, crc: crc}}
			err := record.readDescriptor(bytes.NewReader(data[:tc.width]), 0, uint64(tc.width))
			if (tc.valid && err != nil) || (!tc.valid && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("valid descriptor %v, got %v", tc.valid, err)
			}
		})
	}
}
