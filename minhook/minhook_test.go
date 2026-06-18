//go:build windows && (386 || amd64)

package minhook_test

import (
	"syscall"
	"testing"

	"github.com/MrWildanMD/minhook-go/minhook"
)

func TestInitialize(t *testing.T) {
	if err := minhook.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := minhook.Initialize(); err == nil {
		t.Fatal("expected already initialized")
	}
	if err := minhook.Uninitialize(); err != nil {
		t.Fatal(err)
	}
	if err := minhook.Uninitialize(); err == nil {
		t.Fatal("expected not initialized")
	}
}

func TestHookExport(t *testing.T) {
	if err := minhook.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer minhook.Uninitialize()

	target, err := minhook.ResolveAPI("kernel32.dll", "Sleep")
	if err != nil {
		t.Fatal(err)
	}

	detour := syscall.NewCallback(func(ms uint32) uintptr {
		return 0
	})

	tramp, err := minhook.CreateHook(target, detour)
	if err != nil {
		t.Fatalf("CreateHook: %v", err)
	}
	if tramp == 0 {
		t.Fatal("expected trampoline")
	}

	if err := minhook.EnableHook(target); err != nil {
		t.Fatalf("EnableHook: %v", err)
	}
	if err := minhook.DisableHook(target); err != nil {
		t.Fatalf("DisableHook: %v", err)
	}
	if err := minhook.RemoveHook(target); err != nil {
		t.Fatal(err)
	}
}

func TestResolveAPI(t *testing.T) {
	addr, err := minhook.ResolveAPI("kernel32.dll", "GetCurrentProcessId")
	if err != nil {
		t.Fatal(err)
	}
	if addr == 0 {
		t.Fatal("expected non-zero address")
	}
}

func TestStatusString(t *testing.T) {
	if minhook.StatusOK.String() != "MH_OK" {
		t.Fatalf("unexpected status string: %s", minhook.StatusOK.String())
	}
}

func TestQueueHook(t *testing.T) {
	if err := minhook.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer minhook.Uninitialize()

	target, err := minhook.ResolveAPI("kernel32.dll", "GetTickCount")
	if err != nil {
		t.Fatal(err)
	}
	detour := syscall.NewCallback(func() uintptr { return 0 })

	if _, err := minhook.CreateHook(target, detour); err != nil {
		t.Fatal(err)
	}
	if err := minhook.QueueEnableHook(target); err != nil {
		t.Fatal(err)
	}
	if err := minhook.ApplyQueued(); err != nil {
		t.Fatal(err)
	}
	if err := minhook.QueueDisableHook(minhook.AllHooks); err != nil {
		t.Fatal(err)
	}
	if err := minhook.ApplyQueued(); err != nil {
		t.Fatal(err)
	}
	if err := minhook.RemoveHook(target); err != nil {
		t.Fatal(err)
	}
}
