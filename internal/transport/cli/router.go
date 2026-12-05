package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

type values map[string]string
type handler func(context.Context, values, io.Reader) (any, error)
type operation struct {
	name, summary, required, optional string
	run                               handler
}

var uuid = regexp.MustCompile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// Run dispatches a developer command and returns its process exit code.
func Run(ctx context.Context, args []string, in io.Reader, out, diagnostic io.Writer) int {
	ops := operations()
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "help")) {
		sort.Slice(ops, func(i, j int) bool { return ops[i].name < ops[j].name })
		for _, op := range ops {
			if _, err := fmt.Fprintf(out, "%s  %s\n", op.name, op.summary); err != nil {
				return 1
			}
		}
		return 0
	}
	for _, op := range ops {
		if len(args) < 2 || strings.Join(args[:2], " ") != op.name {
			continue
		}
		fs := flag.NewFlagSet(op.name, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		params := map[string]*string{}
		for _, name := range strings.Fields(op.required + " " + op.optional) {
			params[name] = fs.String(name, "", name)
		}
		format := fs.String("format", "json", "output format")
		var helpErr error
		fs.Usage = func() {
			_, helpErr = fmt.Fprintf(out, "%s — %s\nRequired flags: %s\nOptional flags: %s --format=json\n", op.name, op.summary, op.required, op.optional)
		}
		if err := fs.Parse(args[2:]); errors.Is(err, flag.ErrHelp) {
			if helpErr != nil {
				return 1
			}
			return 0
		} else if err != nil || fs.NArg() != 0 || *format != "json" {
			_, _ = fmt.Fprintln(diagnostic, "invalid arguments; use --help")
			return 2
		}
		v := values{}
		for n, p := range params {
			v[n] = *p
			if strings.HasSuffix(n, "-id") && *p != "" && !uuid.MatchString(*p) {
				_, _ = fmt.Fprintln(diagnostic, "invalid UUID for --"+n)
				return 2
			}
		}
		for _, n := range strings.Fields(op.required) {
			if v[n] == "" {
				_, _ = fmt.Fprintln(diagnostic, "missing --"+n)
				return 2
			}
		}
		timeout, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		reserved, reservation, err := reserveCredentials(timeout, v)
		if err != nil {
			_, _ = fmt.Fprintln(diagnostic, err)
			return failureCode(timeout, err)
		}
		if reservation != nil {
			defer reservation.finish()
		}
		result, err := op.run(reserved, v, in)
		if err != nil {
			_, _ = fmt.Fprintln(diagnostic, err)
			return failureCode(timeout, err)
		}
		if err = json.NewEncoder(out).Encode(result); err != nil {
			_, _ = fmt.Fprintln(diagnostic, "unable to write receipt")
			return 1
		}
		return 0
	}
	_, _ = fmt.Fprintln(diagnostic, "unknown owner command; use --help")
	return 2
}

func failureCode(ctx context.Context, err error) int {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return 130
	}
	var conflict *HTTPError
	if errors.As(err, &conflict) && conflict.Status == 409 {
		return 4
	}
	if errors.Is(err, errSeedConflict) {
		return 4
	}
	return 1
}

func input(v values, in io.Reader, target any) error {
	var r io.Reader = in
	if path := v["input"]; path != "" && path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return errors.New("unable to open input")
		}
		defer func() { _ = file.Close() }()
		stat, err := file.Stat()
		if err != nil || !stat.Mode().IsRegular() {
			return errors.New("expected regular input file")
		}
		r = file
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return errors.New("invalid input size")
	}
	if len(strings.TrimSpace(string(data))) == 0 || strings.TrimSpace(string(data)) == "null" {
		return errors.New("expected JSON input")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("input does not match command schema")
	}
	return nil
}
