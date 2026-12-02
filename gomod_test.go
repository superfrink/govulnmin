package main

import "testing"

// A command that fails without a message still fails: the error must not be
// swallowed when there is no stderr to report.
func TestOutputWithoutStderrIsAnError(t *testing.T) {
	r := &runner{dir: t.TempDir()}
	if _, err := r.output("false"); err == nil {
		t.Fatal("expected an error from a command that exits non-zero")
	}
	if _, err := r.output("echo", "hi"); err != nil {
		t.Fatalf("echo failed: %v", err)
	}
}
