//go:build windows && 386

package trampoline

import (
	"unsafe"

	"github.com/MrWildanMD/minhook-go/internal/disasm"
	"github.com/MrWildanMD/minhook-go/internal/memory"
)

// Create builds a trampoline function in buffer at cfg.Trampoline.
func Create(cfg Config) (Result, bool) {
	return create386(cfg)
}

func create386(cfg Config) (Result, bool) {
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
			rel := int32(pOldInst - (pNewInst + sizeJmpRel))
			inst := encodeJmpRel(rel)
			pCopySrc = unsafe.Pointer(&inst)
			copySize = sizeJmpRel
			finished = true
		} else if hs.Opcode == 0xE8 {
			dest := pOldInst + uintptr(hs.Len) + uintptr(int32(hs.Imm32))
			rel := int32(dest - (pNewInst + sizeCallRel))
			inst := encodeCallRel(rel)
			pCopySrc = unsafe.Pointer(&inst)
			copySize = sizeCallRel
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
				rel := int32(dest - (pNewInst + sizeJmpRel))
				inst := encodeJmpRel(rel)
				pCopySrc = unsafe.Pointer(&inst)
				copySize = sizeJmpRel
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
				rel := int32(dest - (pNewInst + sizeJccRel))
				inst := encodeJccRel(cond, rel)
				pCopySrc = unsafe.Pointer(&inst)
				copySize = sizeJccRel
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

	result.Relay = cfg.Detour
	return result, true
}
