//go:build windows && (386 || amd64)

package memory

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procFlushInstructionCache = windows.NewLazySystemDLL("kernel32.dll").NewProc("FlushInstructionCache")

// Protect changes memory protection and returns the previous protection.
func Protect(addr uintptr, size uintptr, newProtect uint32) (oldProtect uint32, err error) {
	err = windows.VirtualProtect(addr, size, newProtect, &oldProtect)
	return oldProtect, err
}

// Write writes data to addr after temporarily making it writable.
func Write(addr uintptr, data []byte) error {
	old, err := Protect(addr, uintptr(len(data)), pageExecuteReadWrite)
	if err != nil {
		return err
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(data)), data)
	_, err = Protect(addr, uintptr(len(data)), old)
	return err
}

// FlushInstructionCache flushes the instruction cache for the given range.
func FlushInstructionCache(addr uintptr, size uintptr) {
	_, _, _ = procFlushInstructionCache.Call(
		uintptr(windows.CurrentProcess()),
		addr,
		size,
	)
}

var procGetModuleHandleEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleExW")

// IsExecutableAddress reports whether addr points to committed executable memory.
func IsExecutableAddress(addr uintptr) bool {
	if addr == 0 {
		return false
	}
	var mbi windows.MemoryBasicInformation
	err := windows.VirtualQuery(addr, &mbi, unsafe.Sizeof(mbi))
	if err == nil && mbi.State == windows.MEM_COMMIT && mbi.Protect&uint32(pageExecuteFlags) != 0 {
		return true
	}
	const (
		fromAddress      = 0x00000004
		unchangedRefCount = 0x00000002
	)
	var mod uintptr
	r, _, _ := procGetModuleHandleEx.Call(
		fromAddress|unchangedRefCount,
		addr,
		uintptr(unsafe.Pointer(&mod)),
	)
	return r != 0
}
