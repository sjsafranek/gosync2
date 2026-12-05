package main

import (
	"os"
	"path/filepath"
)

func getServiceName() string {
	exePath, err := os.Executable()
	if err != nil {
		panic(err)
	}
	binaryName := filepath.Base(exePath)
	return binaryName
}
