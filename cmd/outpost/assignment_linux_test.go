package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCLISourceAssignmentRequiresPrivateInputsOnly(t *testing.T) {
	checkAssignmentFlags(t, "source-schedule-assignment")
}

func TestCLISourceAssignmentReviewRequiresPrivateInputsOnly(t *testing.T) {
	checkAssignmentFlags(t, "source-schedule-review")
}

func TestCLISourceAssignmentRefusalRequiresPrivateInputsOnly(t *testing.T) {
	checkAssignmentFlags(t, "source-schedule-refuse")
	checkAssignmentInput(t, "source-schedule-refuse")
}

func TestCLISourceObservationRequiresPrivateInputsOnly(t *testing.T) {
	checkAssignmentFlags(t, "source-schedule-observe")
	dir := teststore.Root(t)
	input := filepath.Join(dir, "observation.json")
	missing := filepath.Join(dir, "not-a-profile.json")
	for _, body := range []string{`{}`, `{"format":"outpost-source-observation-input-1","hold":null}`, `{"format":"outpost-source-assignment-input-1","document":"e30="}`} {
		if err := os.WriteFile(input, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := run(t.Context(), []string{"source-schedule-observe", "--bootstrap", missing, "--input", input})
		if !errors.Is(err, errUsage) {
			t.Fatal("malformed input reached runtime", err)
		}
	}
}

func TestCLISourcePolicyReviewRequiresPrivateInputsOnly(t *testing.T) {
	dir := teststore.Root(t)
	input := filepath.Join(dir, "request")
	missing := filepath.Join(dir, "missing")
	for _, name := range []string{"source-schedule-policy-preview", "source-schedule-policy-apply"} {
		checkAssignmentFlags(t, name)
		for _, body := range []string{`{}`, `{"format":"outpost-source-policy-review-input-1","approval":null}`, `{"format":"outpost-source-assignment-input-1","document":"e30="}`} {
			if err := os.WriteFile(input, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := run(t.Context(), []string{name, "--bootstrap", missing, "--input", input}); !errors.Is(err, errUsage) {
				t.Fatal("invalid review reached runtime", err)
			}
		}
	}
}

func checkAssignmentFlags(t *testing.T, command string) {
	t.Helper()
	for _, args := range [][]string{
		{},
		{"--bootstrap", "/private/profile"},
		{"--input", "/private/order"},
		{"--bootstrap", "relative", "--input", "/private/order"},
		{"--bootstrap", "/private/profile", "--input", "relative"},
		{"--bootstrap", "/private/profile", "--input", "/private/order", "--output", "/extra"},
		{"--bootstrap", "/private/profile", "--input", "/private/order", "--primary-ingress-readback"},
		{"--bootstrap", "/private/profile", "--input", "/private/order", "--input", "/other"},
	} {
		if _, err := run(t.Context(), append([]string{command}, args...)); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected assignment arguments accepted %v: %v", args, err)
		}
	}
}

func TestCLISourceAssignmentRejectsAmbiguousInputBeforeOpeningRuntime(t *testing.T) {
	checkAssignmentInput(t, "source-schedule-assignment")
}

func TestCLISourceAssignmentReviewRejectsAmbiguousInputBeforeOpeningRuntime(t *testing.T) {
	checkAssignmentInput(t, "source-schedule-review")
}

func checkAssignmentInput(t *testing.T, command string) {
	t.Helper()
	dir := teststore.Root(t)
	input := filepath.Join(dir, "assignment.json")
	missing := filepath.Join(dir, "no-bootstrap.json")
	valid := `{"service":"` + strings.Repeat("a", 64) + `","format":"outpost-source-assignment-input-1",
		"minimumMinutes":15,"configurationFile":"/private/policy.json","document":"e30=",
		"expected":{"format":"outpost-source-schedule-1","revision":1,"enabled":false,
		"startUnix":123,"intervalSeconds":900,"attemptSeconds":600,"retrySeconds":60}}`
	invoke := func(raw string) error {
		t.Helper()
		if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := run(t.Context(), []string{command, "--bootstrap", missing, "--input", input})
		return err
	}
	if err := invoke(valid); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("valid local envelope did not reach bootstrap loading", err)
	}
	for _, tc := range [][2]string{
		{`"service":`, `"url":"forbidden","service":`},
		{`"minimumMinutes":15`, `"minimumMinutes":15,"minimumMinutes":15`},
		{`"minimumMinutes":15`, `"MinimumMinutes":15`},
		{`"minimumMinutes":15`, `"minimumMinutes":14`},
		{`"configurationFile":"/private/policy.json"`, `"configurationFile":"policy.json"`},
		{`"enabled":false,`, `"enabled":true,"enabled":false,`},
		{`"enabled":false,`, `"enabled":null,`},
		{`"enabled":false,`, ``},
		{`"enabled":false,`, `"ENABLED":false,`},
		{`"enabled":false,`, `"command":"forbidden","enabled":false,`},
		{`"e30="`, `[123,125]`},
	} {
		if err := invoke(strings.Replace(valid, tc[0], tc[1], 1)); !errors.Is(err, errUsage) {
			t.Fatalf("ambiguous assignment envelope reached bootstrap: %v %v", tc, err)
		}
	}
	if err := invoke(string(bytes.Repeat([]byte(" "), sourceagent.MaxAssignmentInput+1))); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("oversized assignment reached bootstrap", err)
	}
}
