//go:build windows && (386 || amd64)

package thread

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AdjustThreadIP updates a suspended thread's instruction pointer using adjust(oldIP)->newIP.
func AdjustThreadIP(h windows.Handle, adjust func(ip uintptr) (uintptr, bool)) error {
	if runtime.GOARCH == "amd64" {
		return adjustThreadIPAMD64(h, adjust)
	}
	return adjustThreadIP386(h, adjust)
}

func adjustThreadIPAMD64(h windows.Handle, adjust func(ip uintptr) (uintptr, bool)) error {
	type context struct {
		p1Home, p2Home, p3Home, p4Home, p5Home, p6Home uint64
		contextFlags                                     uint32
		mxCsr                                            uint32
		segCs, segDs, segEs, segFs, segGs, segSs         uint16
		eflags                                           uint32
		dr0, dr1, dr2, dr3, dr6, dr7                     uint64
		rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi           uint64
		r8, r9, r10, r11, r12, r13, r14, r15             uint64
		rip                                              uint64
	}
	var ctx context
	ctx.contextFlags = contextControl
	r, _, _ := procGetThreadContext.Call(uintptr(h), uintptr(unsafe.Pointer(&ctx)))
	if r == 0 {
		return windows.GetLastError()
	}
	newIP, ok := adjust(uintptr(ctx.rip))
	if !ok {
		return nil
	}
	ctx.rip = uint64(newIP)
	r, _, _ = procSetThreadContext.Call(uintptr(h), uintptr(unsafe.Pointer(&ctx)))
	if r == 0 {
		return windows.GetLastError()
	}
	return nil
}

func adjustThreadIP386(h windows.Handle, adjust func(ip uintptr) (uintptr, bool)) error {
	type ctx386 struct {
		contextFlags uint32
		dr0          uint32
		dr1          uint32
		dr2          uint32
		dr3          uint32
		dr6          uint32
		dr7          uint32
		floatSave    [112]byte
		contextRegs  struct {
			gs, fs, es, ds uint32
			edi, esi       uint32
			ebx, edx       uint32
			ecx, eax       uint32
			ebp, eip       uint32
			cs, eflags     uint32
			esp, ss        uint32
		}
		extended [512]byte
	}
	var raw ctx386
	raw.contextFlags = contextControl
	r, _, _ := procGetThreadContext.Call(uintptr(h), uintptr(unsafe.Pointer(&raw)))
	if r == 0 {
		return windows.GetLastError()
	}
	newIP, ok := adjust(uintptr(raw.contextRegs.eip))
	if !ok {
		return nil
	}
	raw.contextRegs.eip = uint32(newIP)
	r, _, _ = procSetThreadContext.Call(uintptr(h), uintptr(unsafe.Pointer(&raw)))
	if r == 0 {
		return windows.GetLastError()
	}
	return nil
}
