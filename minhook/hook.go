//go:build windows && (386 || amd64)

package minhook

import (
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/MrWildanMD/minhook-go/internal/memory"
	"github.com/MrWildanMD/minhook-go/internal/thread"
	"github.com/MrWildanMD/minhook-go/internal/trampoline"
	"golang.org/x/sys/windows"
)

const (
	invalidHookPos = ^uint(0)
	allHooksPos    = ^uint(0)

	actionDisable     = 0
	actionEnable      = 1
	actionApplyQueued = 2

	jmpRelSize      = 5
	jmpRelShortSize = 2
)

type hookEntry struct {
	target      uintptr
	detour      uintptr
	trampoline  uintptr
	backup      [8]byte
	patchAbove  bool
	isEnabled   bool
	queueEnable bool
	nIP         int
	oldIPs      [8]byte
	newIPs      [8]byte
}

var (
	initialized atomic.Bool
	lock        sync.Mutex
	hooks       []hookEntry
)

func initialize() Status {
	lock.Lock()
	defer lock.Unlock()
	if initialized.Load() {
		return StatusAlreadyInitialized
	}
	memory.InitializeBuffer()
	initialized.Store(true)
	return StatusOK
}

func uninitialize() Status {
	lock.Lock()
	defer lock.Unlock()
	if !initialized.Load() {
		return StatusNotInitialized
	}
	if st := enableAllHooksLL(false); st != StatusOK {
		return st
	}
	memory.UninitializeBuffer()
	hooks = nil
	initialized.Store(false)
	return StatusOK
}

func createHook(target, detour uintptr, original *uintptr) Status {
	lock.Lock()
	defer lock.Unlock()
	if !initialized.Load() {
		return StatusNotInitialized
	}
	if !memory.IsExecutableAddress(target) {
		return StatusNotExecutable
	}
	if detour == 0 {
		return StatusNotExecutable
	}
	if findHookEntry(target) != invalidHookPos {
		return StatusAlreadyCreated
	}

	buf := memory.AllocateBuffer(target)
	if buf == 0 {
		return StatusMemoryAlloc
	}

	cfg := trampoline.Config{
		Target:     target,
		Detour:     detour,
		Trampoline: buf,
	}
	result, ok := trampoline.Create(cfg)
	if !ok {
		memory.FreeBuffer(buf)
		return StatusUnsupportedFunction
	}

	entry := hookEntry{
		target:     target,
		trampoline: buf,
		patchAbove: result.PatchAbove,
		nIP:        result.NIP,
	}
	if runtime.GOARCH == "amd64" {
		entry.detour = result.Relay
	} else {
		entry.detour = detour
	}
	copy(entry.oldIPs[:], result.OldIPs[:])
	copy(entry.newIPs[:], result.NewIPs[:])

	if result.PatchAbove {
		copy(entry.backup[:], unsafe.Slice((*byte)(unsafe.Pointer(target-jmpRelSize)), jmpRelSize+jmpRelShortSize))
	} else {
		copy(entry.backup[:], unsafe.Slice((*byte)(unsafe.Pointer(target)), jmpRelSize))
	}

	hooks = append(hooks, entry)
	if original != nil {
		*original = buf
	}
	return StatusOK
}

func removeHook(target uintptr) Status {
	lock.Lock()
	defer lock.Unlock()
	if !initialized.Load() {
		return StatusNotInitialized
	}
	pos := findHookEntry(target)
	if pos == invalidHookPos {
		return StatusNotCreated
	}
	if hooks[pos].isEnabled {
		unfreeze, err := freezeThreads(pos, actionDisable)
		if err != nil {
			return StatusMemoryAlloc
		}
		st := enableHookLL(pos, false)
		unfreeze()
		if st != StatusOK {
			return st
		}
	}
	memory.FreeBuffer(hooks[pos].trampoline)
	deleteHookEntry(pos)
	return StatusOK
}

func enableHook(target uintptr, enable bool) Status {
	lock.Lock()
	defer lock.Unlock()
	if !initialized.Load() {
		return StatusNotInitialized
	}
	if target == AllHooks {
		return enableAllHooksLL(enable)
	}
	pos := findHookEntry(target)
	if pos == invalidHookPos {
		return StatusNotCreated
	}
	if hooks[pos].isEnabled == enable {
		if enable {
			return StatusEnabled
		}
		return StatusDisabled
	}
	action := actionDisable
	if enable {
		action = actionEnable
	}
	unfreeze, err := freezeThreads(pos, action)
	if err != nil {
		return StatusMemoryAlloc
	}
	st := enableHookLL(pos, enable)
	unfreeze()
	return st
}

func queueHook(target uintptr, enable bool) Status {
	lock.Lock()
	defer lock.Unlock()
	if !initialized.Load() {
		return StatusNotInitialized
	}
	if target == AllHooks {
		for i := range hooks {
			hooks[i].queueEnable = enable
		}
		return StatusOK
	}
	pos := findHookEntry(target)
	if pos == invalidHookPos {
		return StatusNotCreated
	}
	if hooks[pos].isEnabled == enable {
		if enable {
			return StatusEnabled
		}
		return StatusDisabled
	}
	hooks[pos].queueEnable = enable
	return StatusOK
}

func applyQueued() Status {
	lock.Lock()
	defer lock.Unlock()
	if !initialized.Load() {
		return StatusNotInitialized
	}

	first := invalidHookPos
	for i := range hooks {
		if hooks[i].isEnabled != hooks[i].queueEnable {
			first = uint(i)
			break
		}
	}
	if first == invalidHookPos {
		return StatusOK
	}

	unfreeze, err := freezeThreads(allHooksPos, actionApplyQueued)
	if err != nil {
		return StatusMemoryAlloc
	}
	st := StatusOK
	for i := int(first); i < len(hooks); i++ {
		if hooks[i].isEnabled != hooks[i].queueEnable {
			if s := enableHookLL(uint(i), hooks[i].queueEnable); s != StatusOK {
				st = s
				break
			}
		}
	}
	unfreeze()
	return st
}

func enableAllHooksLL(enable bool) Status {
	first := invalidHookPos
	for i := range hooks {
		if hooks[i].isEnabled != enable {
			first = uint(i)
			break
		}
	}
	if first == invalidHookPos {
		return StatusOK
	}

	action := actionDisable
	if enable {
		action = actionEnable
	}
	unfreeze, err := freezeThreads(allHooksPos, action)
	if err != nil {
		return StatusMemoryAlloc
	}
	st := StatusOK
	for i := int(first); i < len(hooks); i++ {
		if hooks[i].isEnabled != enable {
			if s := enableHookLL(uint(i), enable); s != StatusOK {
				st = s
				break
			}
		}
	}
	unfreeze()
	return st
}

func enableHookLL(pos uint, enable bool) Status {
	h := &hooks[pos]
	patchTarget := h.target
	patchSize := uintptr(jmpRelSize)
	if h.patchAbove {
		patchTarget -= jmpRelSize
		patchSize += jmpRelShortSize
	}

	oldProtect, err := memory.Protect(patchTarget, patchSize, memory.PageExecuteReadWrite)
	if err != nil {
		return StatusMemoryProtect
	}

	patch := unsafe.Slice((*byte)(unsafe.Pointer(patchTarget)), int(patchSize))
	if enable {
		rel := int32(h.detour - (patchTarget + jmpRelSize))
		patch[0] = 0xE9
		patch[1] = byte(rel)
		patch[2] = byte(rel >> 8)
		patch[3] = byte(rel >> 16)
		patch[4] = byte(rel >> 24)
		if h.patchAbove {
			shortRel := int8(0 - (jmpRelShortSize + jmpRelSize))
			patch[jmpRelSize] = 0xEB
			patch[jmpRelSize+1] = byte(shortRel)
		}
	} else {
		copyLen := jmpRelSize
		if h.patchAbove {
			copyLen = jmpRelSize + jmpRelShortSize
		}
		copy(patch, h.backup[:copyLen])
	}

	_, _ = memory.Protect(patchTarget, patchSize, oldProtect)
	memory.FlushInstructionCache(patchTarget, patchSize)

	h.isEnabled = enable
	h.queueEnable = enable
	return StatusOK
}

func findHookEntry(target uintptr) uint {
	for i := range hooks {
		if hooks[i].target == target {
			return uint(i)
		}
	}
	return invalidHookPos
}

func deleteHookEntry(pos uint) {
	last := len(hooks) - 1
	if int(pos) < last {
		hooks[pos] = hooks[last]
	}
	hooks = hooks[:last]
}

func findOldIP(h *hookEntry, ip uintptr) uintptr {
	if h.patchAbove && ip == h.target-jmpRelSize {
		return h.target
	}
	for i := 0; i < h.nIP; i++ {
		if ip == h.trampoline+uintptr(h.newIPs[i]) {
			return h.target + uintptr(h.oldIPs[i])
		}
	}
	if runtime.GOARCH == "amd64" && ip == h.detour {
		return h.target
	}
	return 0
}

func findNewIP(h *hookEntry, ip uintptr) uintptr {
	for i := 0; i < h.nIP; i++ {
		if ip == h.target+uintptr(h.oldIPs[i]) {
			return h.trampoline + uintptr(h.newIPs[i])
		}
	}
	return 0
}

func freezeThreads(pos uint, action int) (func(), error) {
	return thread.Freeze(func(h windows.Handle) error {
		adjust := func(ip uintptr) (uintptr, bool) {
			count := pos + 1
			start := pos
			if pos == allHooksPos {
				start = 0
				count = uint(len(hooks))
			}
			for i := start; i < count; i++ {
				hook := &hooks[i]
				enable := false
				switch action {
				case actionDisable:
					enable = false
				case actionEnable:
					enable = true
				default:
					enable = hook.queueEnable
				}
				if hook.isEnabled == enable {
					continue
				}
				var newIP uintptr
				if enable {
					newIP = findNewIP(hook, ip)
				} else {
					newIP = findOldIP(hook, ip)
				}
				if newIP != 0 {
					return newIP, true
				}
			}
			return 0, false
		}
		return thread.AdjustThreadIP(h, adjust)
	})
}
