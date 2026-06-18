//go:build windows && (386 || amd64)

package hook

import (
	"reflect"
	"syscall"
	"unsafe"
)

// WrapFunction builds a Go callable that invokes a native trampoline pointer.
// Use this to call the original function after hooking. The trampoline must use
// the Windows calling convention for the target signature.
func WrapFunction[T any](trampoline uintptr) T {
	var fn T
	typ := reflect.TypeOf(fn)
	if typ.Kind() != reflect.Func {
		panic("hook: WrapFunction requires a function type")
	}

	v := reflect.MakeFunc(typ, func(args []reflect.Value) []reflect.Value {
		syscallArgs := make([]uintptr, len(args))
		for i, arg := range args {
			syscallArgs[i] = valueToUintptr(arg)
		}
		ret, _, _ := syscall.SyscallN(trampoline, syscallArgs...)

		if typ.NumOut() == 0 {
			return nil
		}
		out := reflect.New(typ.Out(0)).Elem()
		switch typ.Out(0).Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			out.SetInt(int64(ret))
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			out.SetUint(uint64(ret))
		case reflect.Bool:
			out.SetBool(ret != 0)
		default:
			panic("hook: unsupported trampoline return type")
		}
		return []reflect.Value{out}
	})
	return v.Interface().(T)
}

func valueToUintptr(v reflect.Value) uintptr {
	switch v.Kind() {
	case reflect.Pointer, reflect.UnsafePointer:
		return v.Pointer()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uintptr(v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return uintptr(v.Uint())
	case reflect.Bool:
		if v.Bool() {
			return 1
		}
		return 0
	default:
		if v.CanInterface() {
			if p, ok := v.Interface().(unsafe.Pointer); ok {
				return uintptr(p)
			}
		}
		panic("hook: unsupported trampoline argument type: " + v.Type().String())
	}
}
