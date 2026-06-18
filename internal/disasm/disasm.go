//go:build windows && (386 || amd64)

package disasm

import (
	"runtime"
	"unsafe"

	"golang.org/x/arch/x86/x86asm"
)

const maxScan = 128

// Inst describes one decoded x86/x64 instruction.
type Inst struct {
	Len     int
	Bytes   []byte
	HasError bool
}

func mode() int {
	if runtime.GOARCH == "amd64" {
		return 64
	}
	return 32
}

// DecodeAt decodes one instruction at addr.
func DecodeAt(addr uintptr) Inst {
	const cap = 15
	buf := make([]byte, cap)
	copy(buf, unsafe.Slice((*byte)(unsafe.Pointer(addr)), cap))
	inst, err := x86asm.Decode(buf, mode())
	if err != nil {
		return Inst{HasError: true}
	}
	return Inst{
		Len:   inst.Len,
		Bytes: append([]byte(nil), buf[:inst.Len]...),
	}
}

// IsCodePadding reports whether size bytes at addr are NOP/INT3/00 padding.
func IsCodePadding(addr uintptr, size int) bool {
	if size <= 0 {
		return true
	}
	b0 := *(*byte)(unsafe.Pointer(addr))
	if b0 != 0x00 && b0 != 0x90 && b0 != 0xCC {
		return false
	}
	for i := 1; i < size; i++ {
		if *(*byte)(unsafe.Pointer(addr + uintptr(i))) != b0 {
			return false
		}
	}
	return true
}
