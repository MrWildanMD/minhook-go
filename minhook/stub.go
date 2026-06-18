//go:build !windows || !(386 || amd64)

package minhook

import "errors"

const AllHooks = uintptr(0)

var errUnsupportedPlatform = errors.New("minhook: unsupported platform (requires windows/386 or windows/amd64)")

func Initialize() error { return errUnsupportedPlatform }
func Uninitialize() error { return errUnsupportedPlatform }
func CreateHook(_, _ uintptr) (uintptr, error) { return 0, errUnsupportedPlatform }
func CreateHookAPI(_, _ string, _ uintptr) (uintptr, error) { return 0, errUnsupportedPlatform }
func CreateHookAPIEx(_, _ string, _ uintptr, _ *uintptr) (uintptr, error) {
	return 0, errUnsupportedPlatform
}
func RemoveHook(_ uintptr) error { return errUnsupportedPlatform }
func EnableHook(_ uintptr) error { return errUnsupportedPlatform }
func DisableHook(_ uintptr) error { return errUnsupportedPlatform }
func QueueEnableHook(_ uintptr) error { return errUnsupportedPlatform }
func QueueDisableHook(_ uintptr) error { return errUnsupportedPlatform }
func ApplyQueued() error { return errUnsupportedPlatform }
