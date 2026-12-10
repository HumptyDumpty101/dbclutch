package archive

import (
	"archive/zip"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	localSignature     = 0x04034b50
	centralSignature   = 0x02014b50
	endSignature       = 0x06054b50
	end64Signature     = 0x06064b50
	locator64Signature = 0x07064b50
	descriptorMarker   = 0x08074b50
	localHeaderSize    = 30
	centralHeaderSize  = 46
	endSize            = 22
	end64Size          = 56
	locator64Size      = 20
	zip64ExtraID       = 1
	zip64ExtraHeader   = 4
	maxCentralExtra    = zip64ExtraHeader + 3*8 // sizes and local offset
	maxDirectorySize   = 2*(centralHeaderSize+maxCentralExtra) + len(payloadName) + len(manifestName)
	descriptorFlag     = 1 << 3
	utf8Flag           = 1 << 11
	max32              = 1<<32 - 1
	max16              = 1<<16 - 1
	entryCount         = 2
)

type zipEntry struct {
	dataOffset uint64
	length     uint64
	crc        uint32
}

type zipRecord struct {
	zipEntry
	localOffset uint64
	flags       uint16
	modified    uint32
}

// Parse only the V1 layout. Each region must end where the next starts, so
// neither an embedded ZIP nor a forged entry count expands what we read.
func zipLayout(reader io.ReaderAt, size uint64) ([entryCount]zipEntry, error) {
	var entries [entryCount]zipEntry
	start, end, err := directorySpan(reader, size)
	if err != nil {
		return entries, err
	}
	directory := make([]byte, end-start)
	if err := readAt(reader, directory, start); err != nil {
		return entries, err
	}
	var nextLocal uint64
	for index, name := range [entryCount]string{payloadName, manifestName} {
		record, tail, err := centralRecord(directory, name)
		if err != nil || record.localOffset != nextLocal {
			return entries, ErrInvalid
		}
		next, err := record.readLocal(reader, name, start)
		if err != nil {
			return entries, err
		}
		directory = tail
		nextLocal = next
		entries[index] = record.zipEntry
	}
	if len(directory) != 0 || nextLocal != start {
		return entries, ErrInvalid
	}
	return entries, nil
}

func directorySpan(reader io.ReaderAt, size uint64) (uint64, uint64, error) {
	if size < endSize {
		return 0, 0, ErrInvalid
	}
	end := size - endSize
	var eocd [endSize]byte
	if err := readAt(reader, eocd[:], end); err != nil {
		return 0, 0, err
	}
	count := u16(eocd[10:])
	if u32(eocd[:]) != endSignature || u32(eocd[4:]) != 0 || u16(eocd[8:]) != count || u16(eocd[20:]) != 0 {
		return 0, 0, ErrInvalid
	}
	length, start := uint64(u32(eocd[12:])), uint64(u32(eocd[16:]))
	if length == max32 || start == max32 || count == max16 {
		actualStart, actualLength, actualEnd, err := zip64Directory(reader, end)
		if err != nil {
			return 0, 0, err
		}
		if (count != max16 && count != entryCount) ||
			(length != max32 && length != actualLength) || (start != max32 && start != actualStart) {
			return 0, 0, ErrInvalid
		}
		start, length, end, count = actualStart, actualLength, actualEnd, entryCount
	}
	if count != entryCount || length > uint64(maxDirectorySize) || start > end || length != end-start {
		return 0, 0, ErrInvalid
	}
	return start, end, nil
}

func zip64Directory(reader io.ReaderAt, end uint64) (uint64, uint64, uint64, error) {
	if end < end64Size+locator64Size {
		return 0, 0, 0, ErrInvalid
	}
	offset := end - end64Size - locator64Size
	var suffix [end64Size + locator64Size]byte
	if err := readAt(reader, suffix[:], offset); err != nil {
		return 0, 0, 0, err
	}
	record, locator := suffix[:end64Size], suffix[end64Size:]
	if u32(locator) != locator64Signature || u32(locator[4:]) != 0 || u64(locator[8:]) != offset ||
		u32(locator[16:]) != 1 || u32(record) != end64Signature || u64(record[4:]) != end64Size-12 ||
		u32(record[16:]) != 0 || u32(record[20:]) != 0 || u64(record[24:]) != entryCount || u64(record[32:]) != entryCount {
		return 0, 0, 0, ErrInvalid
	}
	return u64(record[48:]), u64(record[40:]), offset, nil
}

func centralRecord(data []byte, name string) (zipRecord, []byte, error) {
	var record zipRecord
	if len(data) < centralHeaderSize || u32(data) != centralSignature {
		return record, nil, ErrInvalid
	}
	nameLength, extraLength := int(u16(data[28:])), int(u16(data[30:]))
	nameEnd := centralHeaderSize + nameLength
	extraEnd := nameEnd + extraLength
	mode := zip.FileHeader{CreatorVersion: u16(data[4:]), ExternalAttrs: u32(data[38:])}
	flags := u16(data[8:])
	if nameLength != len(name) || extraLength > maxCentralExtra || extraEnd > len(data) ||
		string(data[centralHeaderSize:nameEnd]) != name || !mode.Mode().IsRegular() ||
		flags & ^uint16(descriptorFlag|utf8Flag) != 0 || u16(data[10:]) != zip.Store ||
		u16(data[32:]) != 0 || u16(data[34:]) != 0 {
		return record, nil, ErrInvalid
	}
	sizes := []uint64{uint64(u32(data[24:])), uint64(u32(data[20:])), uint64(u32(data[42:]))}
	if !readZip64Extra(data[nameEnd:extraEnd], sizes) || sizes[0] != sizes[1] {
		return record, nil, ErrInvalid
	}
	record.length, record.localOffset = sizes[0], sizes[2]
	record.crc, record.flags, record.modified = u32(data[16:]), flags, u32(data[12:])
	return record, data[extraEnd:], nil
}

func (record *zipRecord) readLocal(reader io.ReaderAt, name string, end uint64) (uint64, error) {
	if record.localOffset > end || uint64(localHeaderSize+len(name)) > end-record.localOffset {
		return 0, ErrInvalid
	}
	var header [localHeaderSize]byte
	if err := readAt(reader, header[:], record.localOffset); err != nil {
		return 0, err
	}
	extraSize := int(u16(header[28:]))
	if u32(header[:]) != localSignature || u16(header[6:]) != record.flags ||
		u16(header[8:]) != zip.Store || u32(header[10:]) != record.modified ||
		int(u16(header[26:])) != len(name) || extraSize > maxCentralExtra {
		return 0, ErrInvalid
	}
	record.dataOffset = record.localOffset + localHeaderSize + uint64(len(name)+extraSize)
	if record.dataOffset > end || record.length > end-record.dataOffset {
		return 0, ErrInvalid
	}
	localFields := make([]byte, len(name)+extraSize)
	if err := readAt(reader, localFields, record.localOffset+localHeaderSize); err != nil {
		return 0, err
	}
	if string(localFields[:len(name)]) != name {
		return 0, ErrInvalid
	}
	next := record.dataOffset + record.length
	sizes := []uint64{uint64(u32(header[22:])), uint64(u32(header[18:]))}
	if record.flags&descriptorFlag != 0 {
		// Streaming local headers emitted by Go have zero sizes and CRC.
		if sizes[0] != 0 || sizes[1] != 0 || u32(header[14:]) != 0 || extraSize != 0 {
			return 0, ErrInvalid
		}
		return record.readDescriptor(reader, next, end)
	}
	if !readZip64Extra(localFields[len(name):], sizes) || sizes[0] != record.length ||
		sizes[1] != record.length || u32(header[14:]) != record.crc {
		return 0, ErrInvalid
	}
	return next, nil
}

func (record zipRecord) readDescriptor(reader io.ReaderAt, offset, end uint64) (uint64, error) {
	// Include the signature to avoid ambiguity with descriptors whose CRC is the signature.
	size := 16
	if record.length > max32 {
		size = 24
	}
	if end-offset < uint64(size) {
		return 0, ErrInvalid
	}
	var descriptor [24]byte
	if err := readAt(reader, descriptor[:size], offset); err != nil {
		return 0, err
	}
	if u32(descriptor[:]) != descriptorMarker || u32(descriptor[4:]) != record.crc {
		return 0, ErrInvalid
	}
	compressed, stored := uint64(u32(descriptor[8:])), uint64(u32(descriptor[12:]))
	if size == len(descriptor) {
		compressed, stored = u64(descriptor[8:]), u64(descriptor[16:])
	}
	if compressed != record.length || stored != record.length {
		return 0, ErrInvalid
	}
	return offset + uint64(size), nil
}

func readZip64Extra(extra []byte, fields []uint64) bool {
	hasZip64 := len(extra) > 0
	if hasZip64 {
		if len(extra) < zip64ExtraHeader || u16(extra) != zip64ExtraID ||
			int(u16(extra[2:])) != len(extra)-zip64ExtraHeader {
			return false
		}
		extra = extra[zip64ExtraHeader:]
	}
	hasSentinel := false
	for i, value := range fields {
		if value == max32 {
			if len(extra) < 8 {
				return false
			}
			hasSentinel = true
			fields[i] = u64(extra)
			extra = extra[8:]
		}
	}
	return len(extra) == 0 && hasZip64 == hasSentinel
}

func readAt(reader io.ReaderAt, buffer []byte, offset uint64) error {
	n, err := reader.ReadAt(buffer, int64(offset))
	if n == len(buffer) && (err == nil || err == io.EOF) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("read archive structure: %w", err)
}

func u16(data []byte) uint16 { return binary.LittleEndian.Uint16(data) }
func u32(data []byte) uint32 { return binary.LittleEndian.Uint32(data) }
func u64(data []byte) uint64 { return binary.LittleEndian.Uint64(data) }
