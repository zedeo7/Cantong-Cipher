package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

func writeKAT(w io.Writer) error {
	doc, err := FixedKATDocument()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

func runSelfTest(w io.Writer) error {
	checks, err := runReferenceChecks()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(struct {
		Name     string   `json:"name"`
		SelfTest string   `json:"self_test"`
		Checks   []string `json:"checks"`
		Status   string   `json:"status"`
	}{
		Name:     "H512-G3.12-GOREF-KAT-v1",
		SelfTest: "ok",
		Checks:   checks,
		Status:   "RESEARCH REFERENCE ONLY; G4 OPEN; suite 6 not frozen; not production",
	})
}

func main() {
	selfTest := flag.Bool("self-test", false, "run fixed KAT and negative reference checks, print JSON summary")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: go run . [-self-test]")
		fmt.Fprintln(flag.CommandLine.Output(), "  no flag: print the deterministic H512 G3.12 T6 KAT JSON")
		fmt.Fprintln(flag.CommandLine.Output(), "  -self-test: run KAT/tag/C/ctx/nonce/length checks and print a JSON summary")
	}
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	var err error
	if *selfTest {
		err = runSelfTest(os.Stdout)
	} else {
		err = writeKAT(os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "g312_goref:", err)
		os.Exit(1)
	}
}
