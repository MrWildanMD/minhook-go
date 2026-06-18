//go:build windows && (386 || amd64)

package disasm

import (
	"runtime"
	"unsafe"

	"golang.org/x/arch/x86/x86asm"
)

// Info holds fields used by the trampoline builder (HDE-compatible subset).
type Info struct {
	Len      int
	Opcode   byte
	Opcode2  byte
	ModRM    byte
	ModRMReg byte
	Disp32   int32
	Imm8     int8
	Imm32    int32
	Flags    uint32
	HasError bool
}

const flagError = 1 << 0

func archMode() int {
	if runtime.GOARCH == "amd64" {
		return 64
	}
	return 32
}

// ParseAt decodes one instruction at addr into HDE-like fields.
func ParseAt(addr uintptr) Info {
	buf := make([]byte, 15)
	copy(buf, unsafe.Slice((*byte)(unsafe.Pointer(addr)), 15))
	return Parse(buf)
}

// Parse decodes one instruction from buf.
func Parse(buf []byte) Info {
	inst, err := x86asm.Decode(buf, archMode())
	if err != nil {
		return Info{HasError: true, Flags: flagError}
	}

	info := Info{
		Len:    inst.Len,
		Opcode: buf[0],
	}

	pos := skipPrefixes(buf, inst.Len)
	if pos >= inst.Len {
		return info
	}

	info.Opcode = buf[pos]
	pos++
	if info.Opcode == 0x0F && pos < inst.Len {
		info.Opcode2 = buf[pos]
		pos++
	}

	if pos < inst.Len && hasModRM(info.Opcode, info.Opcode2) {
		info.ModRM = buf[pos]
		info.ModRMReg = (info.ModRM >> 3) & 7
	}

	extractOperands(buf[:inst.Len], pos, &info)
	return info
}

func skipPrefixes(buf []byte, limit int) int {
	pos := 0
	for pos < limit {
		b := buf[pos]
		switch b {
		case 0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65:
			pos++
			continue
		}
		if runtime.GOARCH == "amd64" && b >= 0x40 && b <= 0x4F {
			pos++
			continue
		}
		break
	}
	return pos
}

func extractOperands(inst []byte, modrmPos int, info *Info) {
	if !hasModRM(info.Opcode, info.Opcode2) || modrmPos >= len(inst) {
		if info.Opcode == 0xEB && len(inst) >= 2 {
			info.Imm8 = int8(inst[1])
		} else if info.Opcode == 0xE9 && len(inst) >= 5 {
			info.Imm32 = int32(readU32(inst[len(inst)-4:]))
		} else if info.Opcode == 0xE8 && len(inst) >= 5 {
			info.Imm32 = int32(readU32(inst[len(inst)-4:]))
		}
		return
	}

	mod := (info.ModRM >> 6) & 3
	rm := info.ModRM & 7
	pos := modrmPos + 1
	if rm == 4 && mod != 3 {
		pos++
	}
	switch mod {
	case 0:
		if rm == 5 && runtime.GOARCH == "amd64" && pos+4 <= len(inst) {
			info.Disp32 = int32(readU32(inst[pos : pos+4]))
		}
	case 1:
		if pos < len(inst) {
			info.Disp32 = int32(int8(inst[pos]))
		}
		pos++
	case 2:
		if pos+4 <= len(inst) {
			info.Disp32 = int32(readU32(inst[pos : pos+4]))
		}
		pos += 4
	}

	switch info.Opcode {
	case 0xEB:
		if len(inst) >= modrmPos+2 {
			info.Imm8 = int8(inst[len(inst)-1])
		}
	case 0xE8, 0xE9:
		if len(inst) >= 5 {
			info.Imm32 = int32(readU32(inst[len(inst)-4:]))
		}
	case 0x0F:
		if info.Opcode2 >= 0x80 && len(inst) >= 6 {
			info.Imm32 = int32(readU32(inst[len(inst)-4:]))
		}
	case 0x70:
		if len(inst) >= 2 {
			info.Imm8 = int8(inst[1])
		}
	}
}

func readU32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func hasModRM(op, op2 byte) bool {
	if op == 0x0F {
		switch op2 {
		case 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F:
			return true
		}
	}
	switch op {
	case 0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B,
		0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B, 0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
		0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
		0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF:
		return true
	}
	return false
}
