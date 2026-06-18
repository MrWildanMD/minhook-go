//go:build !windows || !(386 || amd64)

package hook

import "errors"

var errUnsupported = errors.New("hook: unsupported platform (requires windows/386 or windows/amd64)")

type Hook struct{}

func NewHook[T any](target uintptr, detour T) (*Hook, error) { return nil, errUnsupported }
func NewHookProc[T any](module, proc string, detour T) (*Hook, error) { return nil, errUnsupported }
func (h *Hook) Close() error { return errUnsupported }
func (h *Hook) Disable() error { return errUnsupported }
func (h *Hook) Enable() error { return errUnsupported }
func WrapFunction[T any](trampoline uintptr) T { panic(errUnsupported) }
