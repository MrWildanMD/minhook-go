//go:build windows && (386 || amd64)

package minhook

import (
	"syscall"
)

// CreateHookAPI creates a hook for an exported function in a loaded module.
func CreateHookAPI(module, proc string, detour uintptr) (original uintptr, err error) {
	return CreateHookAPIEx(module, proc, detour, nil)
}

// CreateHookAPIEx creates a hook and optionally returns the resolved target address.
func CreateHookAPIEx(module, proc string, detour uintptr, targetOut *uintptr) (original uintptr, err error) {
	target, st := resolveAPI(module, proc)
	if st != StatusOK {
		return 0, st
	}
	if targetOut != nil {
		*targetOut = target
	}
	return CreateHook(target, detour)
}

func resolveAPI(module, proc string) (uintptr, Status) {
	handle, err := syscall.LoadLibrary(module)
	if err != nil {
		return 0, StatusModuleNotFound
	}
	defer syscall.FreeLibrary(handle)

	addr, err := syscall.GetProcAddress(handle, proc)
	if err != nil {
		return 0, StatusFunctionNotFound
	}
	return addr, StatusOK
}

// ResolveAPI returns the address of an exported function without creating a hook.
func ResolveAPI(module, proc string) (uintptr, error) {
	addr, st := resolveAPI(module, proc)
	if st != StatusOK {
		return 0, st
	}
	return addr, nil
}

// ProcAddr is a convenience wrapper around syscall for module/proc resolution.
func ProcAddr(module, proc string) uintptr {
	dll := syscall.NewLazyDLL(module)
	p := dll.NewProc(proc)
	return p.Addr()
}
