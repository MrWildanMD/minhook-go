//go:build windows && (386 || amd64)

package minhook

// AllHooks is the MH_ALL_HOOKS sentinel (NULL in MinHook).
const AllHooks = uintptr(0)

// Initialize initializes the hook library. Call exactly once at startup.
func Initialize() error {
	return statusToError(initialize())
}

// Uninitialize tears down the hook library. Call exactly once at shutdown.
func Uninitialize() error {
	return statusToError(uninitialize())
}

// CreateHook creates a hook for target in disabled state.
// Returns the trampoline address used to call the original function.
func CreateHook(target, detour uintptr) (original uintptr, err error) {
	var orig uintptr
	st := createHook(target, detour, &orig)
	if st != StatusOK {
		return 0, st
	}
	return orig, nil
}

// EnableHook enables a hook for target, or all hooks when target is AllHooks.
func EnableHook(target uintptr) error {
	return statusToError(enableHook(target, true))
}

// DisableHook disables a hook for target, or all hooks when target is AllHooks.
func DisableHook(target uintptr) error {
	return statusToError(enableHook(target, false))
}

// QueueEnableHook queues a hook to be enabled on the next ApplyQueued call.
func QueueEnableHook(target uintptr) error {
	return statusToError(queueHook(target, true))
}

// QueueDisableHook queues a hook to be disabled on the next ApplyQueued call.
func QueueDisableHook(target uintptr) error {
	return statusToError(queueHook(target, false))
}

// ApplyQueued applies all queued enable/disable operations in one batch.
func ApplyQueued() error {
	return statusToError(applyQueued())
}

// RemoveHook removes a hook and frees its trampoline buffer.
func RemoveHook(target uintptr) error {
	return statusToError(removeHook(target))
}
