package minhook

import "fmt"

// Status mirrors MinHook MH_STATUS codes.
type Status int

const (
	StatusUnknown Status = -1
	StatusOK      Status = 0

	StatusAlreadyInitialized Status = 1
	StatusNotInitialized     Status = 2
	StatusAlreadyCreated     Status = 3
	StatusNotCreated         Status = 4
	StatusEnabled            Status = 5
	StatusDisabled           Status = 6
	StatusNotExecutable      Status = 7
	StatusUnsupportedFunction Status = 8
	StatusMemoryAlloc        Status = 9
	StatusMemoryProtect      Status = 10
	StatusModuleNotFound     Status = 11
	StatusFunctionNotFound   Status = 12
)

func (s Status) Error() string {
	return s.String()
}

func (s Status) String() string {
	switch s {
	case StatusOK:
		return "MH_OK"
	case StatusAlreadyInitialized:
		return "MH_ERROR_ALREADY_INITIALIZED"
	case StatusNotInitialized:
		return "MH_ERROR_NOT_INITIALIZED"
	case StatusAlreadyCreated:
		return "MH_ERROR_ALREADY_CREATED"
	case StatusNotCreated:
		return "MH_ERROR_NOT_CREATED"
	case StatusEnabled:
		return "MH_ERROR_ENABLED"
	case StatusDisabled:
		return "MH_ERROR_DISABLED"
	case StatusNotExecutable:
		return "MH_ERROR_NOT_EXECUTABLE"
	case StatusUnsupportedFunction:
		return "MH_ERROR_UNSUPPORTED_FUNCTION"
	case StatusMemoryAlloc:
		return "MH_ERROR_MEMORY_ALLOC"
	case StatusMemoryProtect:
		return "MH_ERROR_MEMORY_PROTECT"
	case StatusModuleNotFound:
		return "MH_ERROR_MODULE_NOT_FOUND"
	case StatusFunctionNotFound:
		return "MH_ERROR_FUNCTION_NOT_FOUND"
	default:
		return fmt.Sprintf("MH_UNKNOWN(%d)", int(s))
	}
}

func statusToError(s Status) error {
	if s == StatusOK {
		return nil
	}
	return s
}
