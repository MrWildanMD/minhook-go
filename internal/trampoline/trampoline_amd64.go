//go:build windows && amd64

package trampoline

import (
	"unsafe"

	"github.com/MrWildanMD/minhook-go/internal/disasm"
	"github.com/MrWildanMD/minhook-go/internal/memory"
)

// Create builds a trampoline function in buffer at cfg.Trampoline.
func Create(cfg Config) (Result, bool) {
	return createAMD64(cfg)
}

func createAMD64(cfg Config) (Result, bool) {
	var result Result
	oldPos := 0
	newPos := 0
	jmpDest := uintptr(0)
	finished := false

	for !finished {
		hs := disasm.ParseAt(cfg.Target + uintptr(oldPos))
		if hs.HasError {
			return result, false
		}

		copySize := hs.Len
		pOldInst := cfg.Target + uintptr(oldPos)
		pNewInst := cfg.Trampoline + uintptr(newPos)
		var pCopySrc unsafe.Pointer

		if oldPos >= jmpRelSize {
			inst := encodeJmpAbs(uint64(pOldInst))
			pCopySrc = unsafe.Pointer(&inst)
			copySize = sizeJmpAbs
			finished = true
		} else if isRipRelative(hs) {
			instBuf := make([]byte, hs.Len)
			copy(instBuf, unsafe.Slice((*byte)(unsafe.Pointer(pOldInst)), hs.Len))
			pCopySrc = unsafe.Pointer(&instBuf[0])
			immLen := immSize(hs)
			if immLen >= 4 {
				relPos := hs.Len - immLen - 4
				if relPos >= 0 && relPos+4 <= hs.Len {
					oldTarget := int64(pOldInst) + int64(hs.Len) + int64(hs.Disp32)
					newDisp := int32(oldTarget - (int64(pNewInst) + int64(hs.Len)))
					instBuf[relPos] = byte(newDisp)
					instBuf[relPos+1] = byte(newDisp >> 8)
					instBuf[relPos+2] = byte(newDisp >> 16)
					instBuf[relPos+3] = byte(newDisp >> 24)
				}
			}
			if hs.Opcode == 0xFF && hs.ModRMReg == 4 {
				finished = true
			}
		} else if hs.Opcode == 0xE8 {
			dest := pOldInst + uintptr(hs.Len) + uintptr(int32(hs.Imm32))
			inst := encodeCallAbs(uint64(dest))
			pCopySrc = unsafe.Pointer(&inst)
			copySize = sizeCallAbs
		} else if (hs.Opcode & 0xFD) == 0xE9 {
			dest := pOldInst + uintptr(hs.Len)
			if hs.Opcode == 0xEB {
				dest += uintptr(int8(hs.Imm8))
			} else {
				dest += uintptr(int32(hs.Imm32))
			}
			if cfg.Target <= dest && dest < cfg.Target+uintptr(jmpRelSize) {
				if jmpDest < dest {
					jmpDest = dest
				}
			} else {
				inst := encodeJmpAbs(uint64(dest))
				pCopySrc = unsafe.Pointer(&inst)
				copySize = sizeJmpAbs
				finished = pOldInst >= jmpDest
			}
		} else if (hs.Opcode&0xF0) == 0x70 || (hs.Opcode&0xFC) == 0xE0 || (hs.Opcode2&0xF0) == 0x80 {
			dest := pOldInst + uintptr(hs.Len)
			if (hs.Opcode&0xF0) == 0x70 || (hs.Opcode&0xFC) == 0xE0 {
				dest += uintptr(int8(hs.Imm8))
			} else {
				dest += uintptr(int32(hs.Imm32))
			}
			if cfg.Target <= dest && dest < cfg.Target+uintptr(jmpRelSize) {
				if jmpDest < dest {
					jmpDest = dest
				}
			} else if (hs.Opcode & 0xFC) == 0xE0 {
				return result, false
			} else {
				cond := byte(0)
				if hs.Opcode != 0x0F {
					cond = hs.Opcode & 0x0F
				} else {
					cond = hs.Opcode2 & 0x0F
				}
				inst := encodeJccAbs(cond, uint64(dest))
				pCopySrc = unsafe.Pointer(&inst)
				copySize = sizeJccAbs
			}
		} else if (hs.Opcode & 0xFE) == 0xC2 {
			finished = pOldInst >= jmpDest
		}

		if pOldInst < jmpDest && copySize != hs.Len {
			return result, false
		}
		if newPos+copySize > trampolineMaxSize() {
			return result, false
		}
		if result.NIP >= maxOldIPs {
			return result, false
		}

		result.OldIPs[result.NIP] = byte(oldPos)
		result.NewIPs[result.NIP] = byte(newPos)
		result.NIP++

		if pCopySrc == nil {
			pCopySrc = unsafe.Pointer(pOldInst)
		}
		writeAt(cfg.Trampoline+uintptr(newPos), pCopySrc, copySize)
		newPos += copySize
		oldPos += hs.Len
	}

	if oldPos < jmpRelSize && !disasm.IsCodePadding(cfg.Target+uintptr(oldPos), jmpRelSize-oldPos) {
		if oldPos < jmpRelShortSize && !disasm.IsCodePadding(cfg.Target+uintptr(oldPos), jmpRelShortSize-oldPos) {
			return result, false
		}
		if !memory.IsExecutableAddress(cfg.Target - uintptr(jmpRelSize)) {
			return result, false
		}
		if !disasm.IsCodePadding(cfg.Target-uintptr(jmpRelSize), jmpRelSize) {
			return result, false
		}
		result.PatchAbove = true
	}

	relay := encodeJmpAbs(uint64(cfg.Detour))
	result.Relay = cfg.Trampoline + uintptr(newPos)
	writeAt(result.Relay, unsafe.Pointer(&relay), sizeJmpAbs)

	return result, true
}
