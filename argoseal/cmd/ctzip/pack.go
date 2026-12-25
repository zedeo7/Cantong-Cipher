package main

import (
	"fmt"
	"io"
	"strconv"

	"argoseal/internal/cantong"
)

func cmdPack(args []string, stdout, stderr io.Writer) error {
	p, err := parseFlags(args, map[string]flagSpec{
		"to": {repeatable: true}, "output": {}, "level": {}, "profile": {},
	})
	if err != nil {
		return err
	}
	if p.help {
		fmt.Fprint(stdout, commandHelp["pack"])
		return nil
	}
	src, err := oneInput(p, "源目录")
	if err != nil {
		return err
	}
	out, err := requireOutput(p)
	if err != nil {
		return err
	}
	tos := p.values["to"]
	if len(tos) == 0 {
		return usageErr("缺少 --to 接收者公钥；至少需要一个 --to")
	}
	ls, hasLevel := p.one("level")
	ps, hasProfile := p.one("profile")
	level, err := parseProfile(ls, ps, hasLevel, hasProfile)
	if err != nil {
		return err
	}
	coreArgs := []string{"-o", out, "--level", strconv.Itoa(level)}
	for _, to := range tos {
		coreArgs = append(coreArgs, "--to", to)
	}
	coreArgs = append(coreArgs, src)
	return cantong.RunPackCLI(coreArgs, io.Discard, io.Discard)
}

func cmdUnpack(args []string, stdout, stderr io.Writer) error {
	p, err := parseFlags(args, map[string]flagSpec{
		"input": {}, "output": {}, "vault": {}, "passphrase-file": {}, "max-output": {},
	})
	if err != nil {
		return err
	}
	if p.help {
		fmt.Fprint(stdout, commandHelp["unpack"])
		return nil
	}
	input, err := oneInput(p, "输入归档路径")
	if err != nil {
		return err
	}
	out, err := requireOutput(p)
	if err != nil {
		return err
	}
	vault, ok := p.one("vault")
	if !ok {
		return usageErr("缺少 --vault VAULT")
	}
	coreArgs := []string{"-i", input, "-o", out, "--vault", vault}
	if f, ok := p.one("passphrase-file"); ok {
		coreArgs = append(coreArgs, "--passphrase-file", f)
	}
	if m, ok := p.one("max-output"); ok {
		coreArgs = append(coreArgs, "--max-output", m)
	}
	return cantong.RunUnpackCLI(coreArgs, stdout, stderr)
}
