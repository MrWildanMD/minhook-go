# minhook-go

Pure Go reimplementation of [MinHook](https://github.com/TsudaKageyu/minhook) for Windows x86/x64 — no CGO, no Visual Studio, no prebuilt DLLs.

Repository: [github.com/MrWildanMD/minhook-go](https://github.com/MrWildanMD/minhook-go)

## Features

- MinHook-compatible API (`Initialize`, `CreateHook`, `EnableHook`, `CreateHookAPI`, queue operations, etc.)
- Idiomatic Go helpers (`hook.NewHook`, `hook.WrapFunction`)
- x86 and x64 support
- Thread-safe enable/disable with thread suspension and IP fixups
- Trampoline builder with RIP-relative relocation (ported from MinHook)

## Requirements

- Go 1.22+
- Windows (386 or amd64)

## Install in another project

From your app or mod project:

```powershell
go get github.com/MrWildanMD/minhook-go@latest
```

Then import the packages you need:

| Package | Import | Use for |
|---------|--------|---------|
| Low-level MinHook API | `github.com/MrWildanMD/minhook-go/minhook` | `CreateHook`, `EnableHook`, `CreateHookAPI`, … |
| Typed helpers | `github.com/MrWildanMD/minhook-go/hook` | `NewHook`, `WrapFunction` |

Example `go.mod` after install:

```go
require github.com/MrWildanMD/minhook-go v0.1.0 // or latest tag
```

### Use a local checkout before publishing

If the repo is not on GitHub yet, or you are developing both projects locally:

```powershell
# in your other project
go mod edit -replace github.com/MrWildanMD/minhook-go=D:\modding\minhook-go
go mod tidy
```

Remove the `replace` line once you push to GitHub and `go get` works normally.

### Build constraints

This library only builds on **Windows** (`windows/386` or `windows/amd64`). On Linux/macOS the packages compile stub APIs that return `unsupported platform`. Build your hooking binary on Windows or cross-compile:

```powershell
$env:GOOS="windows"
$env:GOARCH="amd64"
go build -o mymod.exe .
```

## Low-level API (MinHook-compatible)

```go
import (
    "syscall"

    "github.com/MrWildanMD/minhook-go/hook"
    "github.com/MrWildanMD/minhook-go/minhook"
)

func main() {
    minhook.Initialize()
    defer minhook.Uninitialize()

    target := minhook.ProcAddr("user32.dll", "MessageBoxW")

    var orig func(hWnd, text, caption, uType uintptr) uintptr
    tramp, err := minhook.CreateHook(target, syscall.NewCallback(func(
        hWnd, text, caption, uType uintptr,
    ) uintptr {
        // call original via trampoline (see examples/messagebox)
        _ = orig
        return 0
    }))
    if err != nil {
        panic(err)
    }
    _ = hook.WrapFunction[func(hWnd, text, caption, uType uintptr) int32](tramp)

    minhook.EnableHook(minhook.AllHooks)
    defer minhook.DisableHook(minhook.AllHooks)
    defer minhook.RemoveHook(target)
}
```

**Callback note:** `syscall.NewCallback` detours must use **`uintptr` arguments and return value**, even when the real API uses `int32` or pointers.

## Typed API

```go
import (
    "syscall"

    "github.com/MrWildanMD/minhook-go/hook"
    "github.com/MrWildanMD/minhook-go/minhook"
)

type MessageBoxW func(hWnd syscall.Handle, text, caption *uint16, uType uint32) int32

var installed *hook.Hook
installed, err := hook.NewHookProc[func(hWnd, text, caption, uType uintptr) uintptr](
    "user32.dll", "MessageBoxW",
    func(hWnd, text, caption, uType uintptr) uintptr {
        orig := hook.WrapFunction[MessageBoxW](installed.Trampoline)
        return uintptr(orig(syscall.Handle(hWnd), /* ... */))
    },
)
if err != nil {
    panic(err)
}
defer installed.Close()
```

## Example in this repo

```powershell
go run ./examples/messagebox/cmd/messagebox
```

## Migration from gominhook / MinHook.dll

| Before (CGO + DLL) | After (minhook-go) |
|--------------------|--------------------|
| `gominhook.Initialize()` | `minhook.Initialize()` |
| `gominhook.CreateHookAPI("user32", "MessageBoxW", ...)` | `minhook.CreateHookAPI("user32.dll", "MessageBoxW", ...)` |
| Requires `MinHook.x64.dll` | No external native deps |
| Requires C/C++ toolchain | Go toolchain only |

## License

BSD-2-Clause. MinHook algorithm portions are derived from MinHook by Tsuda Kageyu.
