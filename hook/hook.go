//go:build windows && (386 || amd64)

package hook

import (
	"syscall"

	"github.com/MrWildanMD/minhook-go/minhook"
)

// Hook wraps an installed inline hook with typed access to the trampoline.
type Hook struct {
	Target     uintptr
	Trampoline uintptr
	detour     uintptr
	enabled    bool
}

// NewHook installs a hook at target calling detour instead.
// detour must match the target calling convention. When detour is a Go func used
// as a native callback, its return type must be uintptr (syscall.NewCallback requirement).
func NewHook[T any](target uintptr, detour T) (*Hook, error) {
	if err := minhook.Initialize(); err != nil {
		return nil, err
	}

	cb := syscall.NewCallback(detour)
	orig, err := minhook.CreateHook(target, cb)
	if err != nil {
		return nil, err
	}
	if err := minhook.EnableHook(target); err != nil {
		_ = minhook.RemoveHook(target)
		return nil, err
	}

	return &Hook{
		Target:     target,
		Trampoline: orig,
		detour:     cb,
		enabled:    true,
	}, nil
}

// NewHookProc installs a hook on a DLL export.
func NewHookProc[T any](module, proc string, detour T) (*Hook, error) {
	target := minhook.ProcAddr(module, proc)
	if target == 0 {
		return nil, minhook.StatusFunctionNotFound
	}
	return NewHook[T](target, detour)
}

// Close removes the hook and disables it.
func (h *Hook) Close() error {
	if h == nil || h.Target == 0 {
		return nil
	}
	err := minhook.RemoveHook(h.Target)
	h.Target = 0
	return err
}

// Disable disables the hook without removing it.
func (h *Hook) Disable() error {
	if err := minhook.DisableHook(h.Target); err != nil {
		return err
	}
	h.enabled = false
	return nil
}

// Enable enables a previously created hook.
func (h *Hook) Enable() error {
	if err := minhook.EnableHook(h.Target); err != nil {
		return err
	}
	h.enabled = true
	return nil
}
