//go:build windows && (386 || amd64)

package trampoline

import (
	"runtime"
	"unsafe"

	"github.com/MrWildanMD/minhook-go/internal/disasm"
)

const (
	jmpRelSize      = 5
	jmpRelShortSize = 2
	maxOldIPs       = 8
)

// Config holds inputs for trampoline creation.
type Config struct {
	Target     uintptr
	Detour     uintptr
	Trampoline uintptr
}

// Result holds outputs from trampoline creation.
type Result struct {
	Relay      uintptr
	PatchAbove bool
	NIP        int
	OldIPs     [maxOldIPs]byte
	NewIPs     [maxOldIPs]byte
}

func trampolineMaxSize() int {
	if runtime.GOARCH == "amd64" {
		return memorySlotSize() - sizeJmpAbs
	}
	return memorySlotSize()
}

func memorySlotSize() int {
	if runtime.GOARCH == "amd64" {
		return 64
	}
	return 32
}

func writeAt(addr uintptr, src unsafe.Pointer, size int) {
	dst := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	srcSlice := unsafe.Slice((*byte)(src), size)
	copy(dst, srcSlice)
}

func isRipRelative(hs disasm.Info) bool {
	return (hs.ModRM & 0xC7) == 0x05
}

func immSize(hs disasm.Info) int {
	mod := (hs.ModRM >> 6) & 3
	rm := hs.ModRM & 7
	size := 1
	if hs.Opcode == 0x0F {
		size = 2
	}
	if hs.ModRM != 0 || hs.Opcode == 0xFF || hs.Opcode == 0x89 || hs.Opcode == 0x8B {
		size++
	}
	switch mod {
	case 0:
		if rm == 5 && runtime.GOARCH == "amd64" {
			size += 4
		} else if rm == 4 {
			size++
		}
	case 1:
		size++
	case 2:
		size += 4
	}
	if hs.Opcode == 0xC2 {
		size += 2
	} else if hs.Opcode == 0xE8 || hs.Opcode == 0xE9 || (hs.Opcode == 0x0F && hs.Opcode2 >= 0x80) {
		size += 4
	} else if hs.Opcode == 0xEB || (hs.Opcode&0xF0) == 0x70 || (hs.Opcode&0xFC) == 0xE0 {
		size++
	}
	if hs.Len > size {
		return hs.Len - size
	}
	return 0
}
