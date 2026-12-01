package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/AmpedWasTaken/Hijinx/internal/jwt"
)

func runJWT(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("jwt", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "", "JWT file or - for stdin")
	key := flags.String("public-key", "", "trusted RSA public key PEM file")
	asJSON := flags.Bool("json", false, "emit JSON only")
	noColor := flags.Bool("no-color", false, "disable ANSI colors")
	var opts jwt.Options
	flags.StringVar(&opts.Issuer, "issuer", "", "expected issuer")
	flags.StringVar(&opts.Audience, "audience", "", "expected audience")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *file == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "provide --file PATH or --file -")
		return 2
	}
	token, err := readInput(*file)
	if err != nil {
		fmt.Fprintln(stderr, "could not read token:", err)
		return 2
	}
	if *key != "" {
		if *key == "-" {
			fmt.Fprintln(stderr, "public key must be a file")
			return 2
		}
		opts.PublicKey, err = readInput(*key)
		if err != nil {
			fmt.Fprintln(stderr, "could not read public key:", err)
			return 2
		}
	}
	report, err := jwt.Analyze(token, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return 2
		}
		return 0
	}

	banner(out, useColor(out, *noColor))
	fmt.Fprintf(out, "  Signature  %s\n\n", report.Signature)
	for _, c := range report.Checks {
		fmt.Fprintf(out, "  %-13s %-8s %s\n", c.ID, c.Status, c.Detail)
	}
	fmt.Fprintln(out, "\n  Offline analysis only. Server acceptance was not tested.")
	return 0
}

func readInput(path string) ([]byte, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, errors.New("cannot open input file")
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, jwt.MaxSize+1))
	if err != nil || len(data) > jwt.MaxSize {
		return nil, errors.New("unreadable input or exceeds 64 KiB")
	}
	return data, nil
}
