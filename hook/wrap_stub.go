//go:build !windows || !(386 || amd64)

package hook

// WrapFunction is unavailable on this platform.
func WrapFunction[T any](trampoline uintptr) T {
	panic("hook: unsupported platform")
}
