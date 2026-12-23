// Package fault separates failures of SCG and wrong usage from findings: the exit
// code depends on it.
package fault

import "fmt"

// Operational marks a failure as an SCG problem rather than a finding
// about the user's dependencies.
type Operational struct{ Err error }

func (e *Operational) Error() string { return e.Err.Error() }
func (e *Operational) Unwrap() error { return e.Err }

// operational wraps err as an operational failure.
func Operationalf(format string, args ...any) error {
	return &Operational{Err: fmt.Errorf(format, args...)}
}

// Usage marks a command invoked wrongly.
type Usage struct{ Err error }

func (e *Usage) Error() string { return e.Err.Error() }
func (e *Usage) Unwrap() error { return e.Err }

func Usagef(format string, args ...any) error {
	return &Usage{Err: fmt.Errorf(format, args...)}
}
