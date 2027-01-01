package recoveryaudit

import (
	"errors"
	"strings"
	"testing"
)

func TestJournalAdmitsOnlyDefinedRecoveryRecords(t *testing.T) {
	valid := Options{Directory: "/private", Command: "restore", OperationID: strings.Repeat("a", 64), Target: strings.Repeat("1", 64), Scope: "KIT", Reason: "RECOVERY_DRILL"}
	cases := []struct{ command, scope string }{
		{"restore", "KIT"}, {"restore-store", "STORE"}, {"restore-kit", "KIT"},
		{"restore-replica", "WHOLE"}, {"restore-replica", "SELECTED"},
		{"restore-external", "WHOLE"}, {"restore-external", "SELECTED"},
		{"restore-peer", "SELECTED"}, {"list-peer", "METADATA"}, {"list-external", "METADATA"},
	}
	for _, pair := range cases {
		o := valid
		o.Command, o.Scope = pair.command, pair.scope
		j, err := New(o)
		if err != nil || j.dir != o.Directory || j.record.Target != o.Target || j.record.Scope != o.Scope || j.record.Command != o.Command {
			t.Fatalf("journal lost identity for %s/%s", o.Command, o.Scope)
		}
		o.Scope = "unexpected"
		if _, err = New(o); !errors.Is(err, ErrInvalid) {
			t.Fatal("unrecognized scope", o.Command)
		}
	}
	for _, change := range []func(*Options){
		func(o *Options) { o.Target = "private value" },
		func(o *Options) { o.OperationID = strings.ToUpper(o.OperationID) },
		func(o *Options) { o.Directory = "/private/../other" },
		func(o *Options) { o.Command = "export" },
		func(o *Options) { o.Scope = "STORE" },
		func(o *Options) { o.Reason = "POLICY_CHANGE" },
	} {
		o := valid
		change(&o)
		if _, err := New(o); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid audit parameters admitted")
		}
	}
	for _, msg := range []string{"", "source/private", strings.Repeat("A", 49), "free text"} {
		if failureCode(ErrInvalid, func(error) string { return msg }) != "UNAVAILABLE" {
			t.Fatal("unbounded diagnostic retained")
		}
	}
	if failureCode(ErrInvalid, nil) != "UNAVAILABLE" {
		t.Fatal("missing classifier")
	}
}
