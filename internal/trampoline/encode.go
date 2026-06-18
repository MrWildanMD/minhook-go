//go:build windows && (386 || amd64)

package trampoline

import (
	"encoding/binary"
)

const (
	sizeJmpRel      = 5
	sizeJmpRelShort = 2
	sizeJmpAbs      = 14
	sizeCallAbs     = 14
	sizeJccAbs      = 16
	sizeCallRel     = 5
	sizeJccRel      = 6
)

func encodeJmpRel(rel int32) [sizeJmpRel]byte {
	var out [sizeJmpRel]byte
	out[0] = 0xE9
	binary.LittleEndian.PutUint32(out[1:], uint32(rel))
	return out
}

func encodeJmpAbs(addr uint64) [sizeJmpAbs]byte {
	var out [sizeJmpAbs]byte
	out[0] = 0xFF
	out[1] = 0x25
	binary.LittleEndian.PutUint64(out[6:], addr)
	return out
}

func encodeCallAbs(addr uint64) [sizeCallAbs]byte {
	var out [sizeCallAbs]byte
	out[0] = 0xFF
	out[1] = 0x15
	out[2] = 0x02
	out[3] = 0x00
	out[4] = 0x00
	out[5] = 0x00
	out[6] = 0xEB
	out[7] = 0x08
	binary.LittleEndian.PutUint64(out[8:], addr)
	return out
}

func encodeJccAbs(cond byte, addr uint64) [sizeJccAbs]byte {
	var out [sizeJccAbs]byte
	out[0] = 0x71 ^ cond
	out[1] = 0x0E
	out[2] = 0xFF
	out[3] = 0x25
	binary.LittleEndian.PutUint64(out[8:], addr)
	return out
}

func encodeCallRel(rel int32) [sizeCallRel]byte {
	var out [sizeCallRel]byte
	out[0] = 0xE8
	binary.LittleEndian.PutUint32(out[1:], uint32(rel))
	return out
}

func encodeJccRel(cond byte, rel int32) [sizeJccRel]byte {
	var out [sizeJccRel]byte
	out[0] = 0x0F
	out[1] = 0x80 | cond
	binary.LittleEndian.PutUint32(out[2:], uint32(rel))
	return out
}
