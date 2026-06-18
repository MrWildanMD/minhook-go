//go:build windows && (386 || amd64)

package memory

const (
	MemoryBlockSize = 0x1000
	MaxMemoryRange  = 0x40000000
)

const (
	PageExecute          = 0x10
	PageExecuteRead      = 0x20
	PageExecuteReadWrite = 0x40
	PageExecuteWriteCopy = 0x80

	pageExecute          = PageExecute
	pageExecuteRead      = PageExecuteRead
	pageExecuteReadWrite = PageExecuteReadWrite
	pageExecuteWriteCopy = PageExecuteWriteCopy
)

var pageExecuteFlags = pageExecute | pageExecuteRead | pageExecuteReadWrite | pageExecuteWriteCopy
