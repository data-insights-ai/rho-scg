package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/data-insights-ai/rho-scg/platform"
)

// Exit codes. A CI gate has to distinguish "your supply chain changed" from
// "our service was unreachable", and previously both left through the same
// generic error path as exit 1. Since SCG deliberately has no local fallback,
// that made every platform outage look identical to an attack on every
// customer's pipeline simultaneously.
const (
	// ExitClean means everything verified.
	ExitClean = 0
	// ExitFinding means a real security finding: drift, or a secret violation.
	// This is the code to fail a build on and to page someone about.
	ExitFinding = 1
	// ExitOperational means SCG could not complete the check — the platform was
	// unreachable, the budget was spent, the data was stale. It says nothing
	// about the supply chain. Retry it; do not treat it as a detection.
	ExitOperational = 2
	// ExitUsage means the command was invoked wrongly.
	ExitUsage = 64
)

// OperationalError marks a failure as an SCG problem rather than a finding
// about the user's dependencies.
type OperationalError struct{ Err error }

func (e *OperationalError) Error() string { return e.Err.Error() }
func (e *OperationalError) Unwrap() error { return e.Err }

// operational wraps err as an operational failure.
func operational(format string, args ...any) error {
	return &OperationalError{Err: fmt.Errorf(format, args...)}
}

// usageError marks a command invoked wrongly.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }

func usage(format string, args ...any) error {
	return &usageError{err: fmt.Errorf(format, args...)}
}

// newFlags returns a flag set whose Parse errors parseFlags reports: with
// ExitOnError the flag package leaves with 2, which here means an outage.
func newFlags(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ContinueOnError) }

func parseFlags(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return err
	case err != nil:
		return &usageError{err: err}
	case fs.NArg() > 0:
		return usage("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

// reportedError says a command already wrote its result (--json) and
// what exit code it decided on; main exits with it and prints nothing
// more. Returning it instead of calling os.Exit inside the command keeps
// those paths testable.
type reportedError struct {
	code int
	err  error
}

func (e *reportedError) Error() string { return e.err.Error() }
func (e *reportedError) Unwrap() error { return e.err }

// exitCodeFor maps an error to the process exit code.
func exitCodeFor(err error) int {
	if err == nil {
		return ExitClean
	}
	var reported *reportedError
	if errors.As(err, &reported) {
		return reported.code
	}
	var opErr *OperationalError
	if errors.As(err, &opErr) {
		return ExitOperational
	}
	var useErr *usageError
	if errors.As(err, &useErr) {
		return ExitUsage
	}
	// The platform not answering says nothing about a dependency, whichever
	// command asked.
	for _, outage := range []error{platform.ErrUnavailable, platform.ErrRateLimited, platform.ErrUnauthorized, platform.ErrNotConfigured, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, outage) {
			return ExitOperational
		}
	}
	return ExitFinding
}

// finish runs a command. With --json, what it prints for people goes to stderr
// and the result to stdout: fill adds what was found and names the status of a
// finding; any other failure is an "error", since an outage is no finding.
func finish(jsonOut bool, result *JSONResult, run func() error, fill func(*JSONResult) (finding string)) error {
	if !jsonOut {
		return run()
	}
	var err error
	humanToStderr(func() { err = run() })
	finding := fill(result)
	result.Status, result.ExitCode = "ok", exitCodeFor(err)
	if err != nil {
		result.Status, result.Error = "error", err.Error()
		if result.ExitCode == ExitFinding {
			result.Status = finding
		}
	}
	writeJSON(result)
	if err != nil {
		return &reportedError{code: result.ExitCode, err: err}
	}
	return nil
}
