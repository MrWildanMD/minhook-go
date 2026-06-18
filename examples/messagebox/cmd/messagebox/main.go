package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/MrWildanMD/minhook-go/examples/messagebox"
)

func main() {
	flag.Parse()
	if err := messagebox.Example(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
