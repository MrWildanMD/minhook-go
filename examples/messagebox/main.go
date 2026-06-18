//go:build windows && (386 || amd64)

package messagebox

import (
	"fmt"
	"syscall"
	"unsafe"

	"github.com/MrWildanMD/minhook-go/hook"
	"github.com/MrWildanMD/minhook-go/minhook"
)

type messageBoxW func(hWnd syscall.Handle, text, caption *uint16, uType uint32) int32

// RunLowLevel demonstrates the MinHook-compatible API.
func RunLowLevel() error {
	if err := minhook.Initialize(); err != nil {
		return err
	}
	defer minhook.Uninitialize()

	target := minhook.ProcAddr("user32.dll", "MessageBoxW")
	showMessageBox("Before hook (low-level)", target)

	var orig messageBoxW
	tramp, err := minhook.CreateHook(target, syscall.NewCallback(func(
		hWnd, text, caption, uType uintptr,
	) uintptr {
		msg, _ := syscall.UTF16PtrFromString("HOOKED via minhook.CreateHook")
		title, _ := syscall.UTF16PtrFromString("minhook-go")
		return uintptr(orig(syscall.Handle(hWnd), msg, title, uint32(uType)))
	}))
	if err != nil {
		return err
	}
	orig = hook.WrapFunction[messageBoxW](tramp)

	if err := minhook.EnableHook(minhook.AllHooks); err != nil {
		return err
	}
	showMessageBox("Hooked (low-level)", target)

	if err := minhook.DisableHook(minhook.AllHooks); err != nil {
		return err
	}
	showMessageBox("After unhook (low-level)", target)

	return minhook.RemoveHook(target)
}

// RunTyped demonstrates the idiomatic hook package.
func RunTyped() error {
	target := minhook.ProcAddr("user32.dll", "MessageBoxW")
	showMessageBox("Before hook (typed)", target)

	var installed *hook.Hook
	installed, err := hook.NewHook(target, func(
		hWnd, text, caption, uType uintptr,
	) uintptr {
		orig := hook.WrapFunction[messageBoxW](installed.Trampoline)
		msg, _ := syscall.UTF16PtrFromString("HOOKED via hook.NewHook")
		title, _ := syscall.UTF16PtrFromString("minhook-go")
		return uintptr(orig(
			syscall.Handle(hWnd),
			msg,
			title,
			uint32(uType),
		))
	})
	if err != nil {
		return err
	}
	defer installed.Close()

	showMessageBox("Hooked (typed)", target)
	return nil
}

func showMessageBox(caption string, _ uintptr) {
	msg, _ := syscall.UTF16PtrFromString(caption)
	title, _ := syscall.UTF16PtrFromString("minhook-go example")
	showMessageBoxPtr(msg, title)
}

func showMessageBoxPtr(text, caption *uint16) int32 {
	r, _, _ := syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(
		0,
		uintptr(unsafe.Pointer(text)),
		uintptr(unsafe.Pointer(caption)),
		0,
	)
	return int32(r)
}

func Example() error {
	fmt.Println("=== Low-level MinHook API ===")
	if err := RunLowLevel(); err != nil {
		return err
	}
	fmt.Println("=== Typed hook API ===")
	return RunTyped()
}
