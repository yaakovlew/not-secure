package tests

import (
	"os"
	"runtime/pprof"
	"testing"
)

func TestMain(m *testing.M) {
	code := m.Run()

	f, err := os.Create("mem.prof")
	if err == nil {
		defer f.Close()
		pprof.WriteHeapProfile(f)
	}

	os.Exit(code)
}
