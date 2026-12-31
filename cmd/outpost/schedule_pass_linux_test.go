package main

import (
	"errors"
	"testing"
)

func TestCLISourceSchedulePassRequiresPrivateInputsOnly(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--bootstrap", "/private/profile"},
		{"--input", "/private/pass"},
		{"--bootstrap", "relative", "--input", "/private/pass"},
		{"--bootstrap", "/private/profile", "--input", "relative"},
		{"--bootstrap", "/private/profile", "--input", "/private/pass", "--output", "/extra"},
		{"--bootstrap", "/private/profile", "--input", "/private/pass", "--primary-ingress-readback"},
		{"--bootstrap", "/private/profile", "--input", "/private/pass", "--input", "/other"},
	} {
		if _, err := run(t.Context(), append([]string{"source-schedule-pass"}, args...)); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected schedule pass arguments accepted %v: %v", args, err)
		}
	}
}
