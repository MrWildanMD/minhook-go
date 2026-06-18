//go:build windows && (386 || amd64)

package thread

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	threadSuspendResume    = 0x0002
	threadGetContext       = 0x0008
	threadQueryInformation = 0x0040
	threadSetContext       = 0x0010
	threadAccess           = threadSuspendResume | threadGetContext | threadQueryInformation | threadSetContext
	contextControl         = 0x00100001
	th32csSnapThread       = 0x00000004
)

type frozenThreads struct {
	items []uint32
}

// Freeze suspends other process threads and optionally runs fn on each suspended thread.
func Freeze(fn func(windows.Handle) error) (unfreeze func(), err error) {
	ids, err := enumerateThreads()
	if err != nil {
		return nil, err
	}

	ft := frozenThreads{items: ids}
	for i, id := range ft.items {
		if id == 0 {
			continue
		}
		h, err := windows.OpenThread(threadAccess, false, id)
		if err != nil {
			ft.items[i] = 0
			continue
		}
		r, _, _ := procSuspendThread.Call(uintptr(h))
		if int32(r) == -1 {
			ft.items[i] = 0
			windows.CloseHandle(h)
			continue
		}
		if fn != nil {
			_ = fn(h)
		}
		windows.CloseHandle(h)
	}

	return func() { ft.resumeAll() }, nil
}

func (ft *frozenThreads) resumeAll() {
	for _, id := range ft.items {
		if id == 0 {
			continue
		}
		h, err := windows.OpenThread(threadAccess, false, id)
		if err != nil {
			continue
		}
		_, _, _ = procResumeThread.Call(uintptr(h))
		windows.CloseHandle(h)
	}
}

func enumerateThreads() ([]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(th32csSnapThread, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))

	proc := windows.GetCurrentProcessId()
	self := windows.GetCurrentThreadId()

	var ids []uint32
	err = windows.Thread32First(snap, &te)
	if err != nil {
		return nil, err
	}
	for {
		if te.OwnerProcessID == proc && te.ThreadID != self {
			ids = append(ids, te.ThreadID)
		}
		err = windows.Thread32Next(snap, &te)
		if err != nil {
			break
		}
	}
	return ids, nil
}

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetThreadContext = kernel32.NewProc("GetThreadContext")
	procSetThreadContext = kernel32.NewProc("SetThreadContext")
	procSuspendThread    = kernel32.NewProc("SuspendThread")
	procResumeThread     = kernel32.NewProc("ResumeThread")
)
