// Command cantong is the stable 0.1.0-prototype front end. The archive
// pipeline lives in internal/cantong and is shared with ctzip.
package main

import (
	"os"

	"argoseal/internal/cantong"
)

func main() {
	os.Exit(cantong.Main(os.Args[1:], os.Stdout, os.Stderr))
}
