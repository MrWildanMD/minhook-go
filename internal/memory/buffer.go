//go:build windows && (386 || amd64)

package memory

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type memorySlot struct {
	next *memorySlot
	_    [memorySlotSize]byte
}

type memoryBlock struct {
	next      *memoryBlock
	free      *memorySlot
	usedCount uint
}

type systemInfo struct {
	ProcessorArchitecture     uint16
	Reserved                  uint16
	PageSize                  uint32
	MinimumApplicationAddress uintptr
	MaximumApplicationAddress uintptr
	ActiveProcessorMask       uintptr
	NumberOfProcessors        uint32
	ProcessorType             uint32
	AllocationGranularity     uint32
	ProcessorLevel            uint16
	ProcessorRevision         uint16
}

const memFree = 0x00010000

var (
	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemInfo = kernel32.NewProc("GetSystemInfo")
)

var memoryBlocks *memoryBlock

func InitializeBuffer() {}

func UninitializeBuffer() {
	for memoryBlocks != nil {
		next := memoryBlocks.next
		_ = windows.VirtualFree(uintptr(unsafe.Pointer(memoryBlocks)), 0, windows.MEM_RELEASE)
		memoryBlocks = next
	}
}

func AllocateBuffer(origin uintptr) uintptr {
	block := getMemoryBlock(origin)
	if block == nil {
		return 0
	}
	slot := block.free
	block.free = slot.next
	block.usedCount++
	return uintptr(unsafe.Pointer(slot))
}

func FreeBuffer(buf uintptr) {
	targetBlock := (buf / MemoryBlockSize) * MemoryBlockSize
	var prev *memoryBlock
	for block := memoryBlocks; block != nil; block = block.next {
		if uintptr(unsafe.Pointer(block)) == targetBlock {
			slot := (*memorySlot)(unsafe.Pointer(buf))
			slot.next = block.free
			block.free = slot
			block.usedCount--
			if block.usedCount == 0 {
				if prev != nil {
					prev.next = block.next
				} else {
					memoryBlocks = block.next
				}
				_ = windows.VirtualFree(uintptr(unsafe.Pointer(block)), 0, windows.MEM_RELEASE)
			}
			return
		}
		prev = block
	}
}

func getMemoryBlock(origin uintptr) *memoryBlock {
	var si systemInfo
	procGetSystemInfo.Call(uintptr(unsafe.Pointer(&si)))

	minAddr := si.MinimumApplicationAddress
	maxAddr := si.MaximumApplicationAddress

	if runtime.GOARCH == "amd64" {
		if origin > MaxMemoryRange && minAddr < origin-MaxMemoryRange {
			minAddr = origin - MaxMemoryRange
		}
		if maxAddr > origin+MaxMemoryRange {
			maxAddr = origin + MaxMemoryRange
		}
		maxAddr -= MemoryBlockSize - 1
	}

	for block := memoryBlocks; block != nil; block = block.next {
		if runtime.GOARCH == "amd64" {
			bp := uintptr(unsafe.Pointer(block))
			if bp < minAddr || bp >= maxAddr {
				continue
			}
		}
		if block.free != nil {
			return block
		}
	}

	var block *memoryBlock
	if runtime.GOARCH == "amd64" {
		alloc := origin
		for alloc >= minAddr {
			alloc = findPrevFreeRegion(alloc, minAddr, uintptr(si.AllocationGranularity))
			if alloc == 0 {
				break
			}
			block = tryAllocBlock(alloc)
			if block != nil {
				break
			}
		}
		if block == nil {
			alloc = origin
			for alloc <= maxAddr {
				alloc = findNextFreeRegion(alloc, maxAddr, uintptr(si.AllocationGranularity))
				if alloc == 0 {
					break
				}
				block = tryAllocBlock(alloc)
				if block != nil {
					break
				}
			}
		}
	} else {
		block = tryAllocBlock(0)
	}

	if block == nil {
		return nil
	}

	initBlockSlots(block)
	block.next = memoryBlocks
	memoryBlocks = block
	return block
}

func tryAllocBlock(at uintptr) *memoryBlock {
	addr, err := windows.VirtualAlloc(at, MemoryBlockSize, windows.MEM_COMMIT|windows.MEM_RESERVE, pageExecuteReadWrite)
	if err != nil || addr == 0 {
		return nil
	}
	return (*memoryBlock)(unsafe.Pointer(addr))
}

func initBlockSlots(block *memoryBlock) {
	block.free = nil
	block.usedCount = 0
	base := uintptr(unsafe.Pointer(block))
	end := base + MemoryBlockSize - memorySlotSize
	for slotAddr := base + unsafe.Sizeof(memoryBlock{}); slotAddr <= end; slotAddr += memorySlotSize {
		slot := (*memorySlot)(unsafe.Pointer(slotAddr))
		slot.next = block.free
		block.free = slot
	}
}

func findPrevFreeRegion(address, minAddr, gran uintptr) uintptr {
	tryAddr := address - (address % gran) - gran
	for tryAddr >= minAddr {
		var mbi windows.MemoryBasicInformation
		if err := windows.VirtualQuery(tryAddr, &mbi, unsafe.Sizeof(mbi)); err != nil {
			break
		}
		if mbi.State == memFree {
			return tryAddr
		}
		if uintptr(mbi.AllocationBase) < gran {
			break
		}
		tryAddr = uintptr(mbi.AllocationBase) - gran
	}
	return 0
}

func findNextFreeRegion(address, maxAddr, gran uintptr) uintptr {
	tryAddr := address - (address % gran) + gran
	for tryAddr <= maxAddr {
		var mbi windows.MemoryBasicInformation
		if err := windows.VirtualQuery(tryAddr, &mbi, unsafe.Sizeof(mbi)); err != nil {
			break
		}
		if mbi.State == memFree {
			return tryAddr
		}
		tryAddr = uintptr(mbi.BaseAddress) + mbi.RegionSize
		tryAddr += gran - 1
		tryAddr -= tryAddr % gran
	}
	return 0
}
