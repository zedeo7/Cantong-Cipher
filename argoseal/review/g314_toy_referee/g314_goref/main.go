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
		Name:     "H512-G3.14-GOREF-KAT-v1.2",
		SelfTest: "ok",
		Checks:   checks,
		Status:   "RESEARCH REFERENCE ONLY; v1.2 candidate; G4 OPEN; no production suite; not production",
	})
}

func main() {
	selfTest := flag.Bool("self-test", false, "run fixed KAT and negative reference checks, print JSON summary")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: go run . [-self-test]")
		fmt.Fprintln(flag.CommandLine.Output(), "  no flag: print the deterministic H512 G3.14 v1.2 KAT JSON")
		fmt.Fprintln(flag.CommandLine.Output(), "  -self-test: run KAT/tag/C/ctx/nonce/K_ak/length checks and print a JSON summary")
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
		fmt.Fprintln(os.Stderr, "g314_goref:", err)
		os.Exit(1)
	}
}
