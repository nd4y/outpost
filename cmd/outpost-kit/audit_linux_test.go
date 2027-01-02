package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/recoveryaudit"
	"github.com/nd4y/outpost/internal/teststore"
)

const kitAuditPayload = "private offline restore sample"
const kitAuditFile = "выбранная версия.txt"

type kitAuditCase struct {
	command, scope, root, owner, store, version, journal string
}

func kitAuditMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func eachKitAudit(t *testing.T, check func(*testing.T, kitAuditCase)) {
	t.Helper()
	root := teststore.Root(t)
	writer, reader := filepath.Join(root, "owner.json"), filepath.Join(root, "private recovery.json")
	store, kit := filepath.Join(root, "store"), filepath.Join(root, "kit")
	source := filepath.Join(root, "original")
	kitAuditMust(t, os.WriteFile(source, []byte(kitAuditPayload), 0600))
	invoke := func(args ...string) any {
		t.Helper()
		value, err := run(t.Context(), args)
		kitAuditMust(t, err)
		return value
	}
	invoke("keygen", "--owner", writer)
	invoke("recovery-key", "--owner", writer, "--dest", reader)
	saved := invoke("backup", "--owner", writer, "--store", store, "--source", source, "--name", kitAuditFile).(filekit.Stats)
	invoke("export", "--owner", writer, "--store", store, "--version", saved.Version, "--dest", kit)
	kitAuditMust(t, os.Remove(writer))
	kitAuditMust(t, os.Remove(source))
	key, err := filekit.ReadOwner(reader)
	kitAuditMust(t, err)
	if len(key.SigningKey) != 0 {
		t.Fatal("restore fixture has signing authority")
	}
	for _, tc := range []struct{ command, scope, path string }{
		{"restore", "KIT", kit},
		{"restore-store", "STORE", store},
	} {
		t.Run(tc.command, func(t *testing.T) {
			base := filepath.Join(root, tc.command)
			dir := filepath.Join(base, "private audit")
			kitAuditMust(t, os.MkdirAll(dir, 0700))
			check(t, kitAuditCase{tc.command, tc.scope, base, reader, tc.path, saved.Version, dir})
		})
	}
}

func (c kitAuditCase) args(dest string, flags ...string) []string {
	return append([]string{c.command, "--owner", c.owner, "--store", c.store, "--version", c.version, "--dest", dest}, flags...)
}

func (c kitAuditCase) flags(id, reason string) []string {
	return []string{"--audit-dir", c.journal, "--operation", id, "--reason", reason}
}

func (c kitAuditCase) refuse(t *testing.T, ctx context.Context, dest string, want error, flags ...string) {
	t.Helper()
	var out bytes.Buffer
	err := execute(ctx, c.args(dest, flags...), &out)
	if !errors.Is(err, want) || out.Len() != 0 || strings.Contains(err.Error(), c.owner) {
		t.Fatalf("restore refusal: expected %v, got %v and %d output bytes", want, err, out.Len())
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal published a destination")
	}
}

// Use a closed list of fields independent of the production journal type.
// A path, key, payload, raw error or any additional field fails the comparison.
func (c kitAuditCase) record(t *testing.T, id, reason, failure string) []byte {
	t.Helper()
	path := filepath.Join(c.journal, id+".json")
	info, err := os.Lstat(path)
	kitAuditMust(t, err)
	if info.Mode() != 0600 || info.Size() > 4096 {
		t.Fatal("expected a bounded private audit record")
	}
	raw, err := os.ReadFile(path)
	kitAuditMust(t, err)
	var fields map[string]any
	kitAuditMust(t, json.Unmarshal(raw, &fields))
	start, started := fields["startedUnix"].(float64)
	end, finished := fields["completedUnix"].(float64)
	if !started || !finished || start <= 0 || end < start || end > float64(time.Now().Unix()) {
		t.Fatal("invalid audit interval")
	}
	want := map[string]any{
		"format": float64(1), "actorUID": float64(os.Geteuid()), "command": c.command,
		"operationId": id, "reason": reason, "target": c.version, "scope": c.scope,
		"startedUnix": start, "completedUnix": end, "result": "COMPLETE",
	}
	if failure != "" {
		want["result"], want["failureCode"] = "FAILED", failure
	}
	if !reflect.DeepEqual(fields, want) {
		t.Fatal("unexpected restore audit fields")
	}
	return raw
}

func TestKitRestoreAuditKeepsRecoveryContract(t *testing.T) {
	eachKitAudit(t, func(t *testing.T, c kitAuditCase) {
		plain, err := run(t.Context(), c.args(filepath.Join(c.root, "plain")))
		kitAuditMust(t, err)
		want, err := json.Marshal(plain)
		kitAuditMust(t, err)
		id := strings.Repeat("a", 64)
		reason := "RECOVERY_DRILL"
		if c.command == "restore-store" {
			reason = "OPERATOR_REQUEST"
		}
		dest := filepath.Join(c.root, "восстановленная копия")
		var out bytes.Buffer
		kitAuditMust(t, execute(t.Context(), c.args(dest, c.flags(id, reason)...), &out))
		var envelope struct {
			Operation, Format string
			Result            json.RawMessage
		}
		kitAuditMust(t, json.Unmarshal(out.Bytes(), &envelope))
		if envelope.Operation != c.command || envelope.Format != filekit.Format || !bytes.Equal(envelope.Result, want) {
			t.Fatal("audit changed restore result")
		}
		got, err := os.ReadFile(filepath.Join(dest, kitAuditFile))
		kitAuditMust(t, err)
		if string(got) != kitAuditPayload {
			t.Fatal("restored payload differs")
		}
		before := c.record(t, id, reason, "")
		// Changing the reason and choosing a fresh destination cannot reuse a consumed ID.
		c.refuse(t, t.Context(), filepath.Join(c.root, "replay"), os.ErrExist, c.flags(id, "INCIDENT_RESPONSE")...)
		if !bytes.Equal(before, c.record(t, id, reason, "")) {
			t.Fatal("replay changed a completed event")
		}
	})
}

func TestKitRestoreAuditBeforeOwnerAndReplay(t *testing.T) {
	eachKitAudit(t, func(t *testing.T, c kitAuditCase) {
		missing := c
		missing.owner = filepath.Join(c.root, "private missing reader.json")
		id := strings.Repeat("b", 64)
		flags := c.flags(id, "INCIDENT_RESPONSE")
		missing.refuse(t, t.Context(), filepath.Join(c.root, "failed"), os.ErrNotExist, flags...)
		before := c.record(t, id, "INCIDENT_RESPONSE", "UNAVAILABLE")
		missing.refuse(t, t.Context(), filepath.Join(c.root, "still-missing"), os.ErrExist, flags...)
		// Returning the correct recovery key does not authorize another attempt.
		c.refuse(t, t.Context(), filepath.Join(c.root, "replay"), os.ErrExist, flags...)
		if !bytes.Equal(before, c.record(t, id, "INCIDENT_RESPONSE", "UNAVAILABLE")) {
			t.Fatal("replay changed a failed event")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		next := strings.Repeat("c", 64)
		missing.refuse(t, ctx, filepath.Join(c.root, "canceled"), context.Canceled, c.flags(next, "OPERATOR_REQUEST")...)
		if _, err := os.Lstat(filepath.Join(c.journal, next+".json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("pre-canceled request was admitted")
		}
	})
}

func TestKitRestoreAuditRequiresCompleteFlags(t *testing.T) {
	eachKitAudit(t, func(t *testing.T, c kitAuditCase) {
		// If argument validation runs too late, opening this key would
		// produce a read error instead of the expected usage error.
		c.owner = filepath.Join(c.root, "missing-reader.json")
		id := strings.Repeat("d", 64)
		dest := filepath.Join(c.root, "invalid")
		flags := c.flags(id, "OPERATOR_REQUEST")
		reject := func(args []string) {
			t.Helper()
			c.refuse(t, t.Context(), dest, filekit.ErrInvalid, args...)
		}
		for i, invalid := range []string{"relative", strings.ToUpper(id), "private/free text"} {
			j := 2 * i
			reject(flags[j : j+2])
			reject(slices.Delete(slices.Clone(flags), j, j+2))
			reject(append(slices.Clone(flags), flags[j]+"="+flags[j+1]))
			for _, value := range []string{"", invalid} {
				bad := slices.Clone(flags)
				bad[j+1] = value
				reject(bad)
			}
		}
		reject([]string{"--audit-dir=", "--operation=", "--reason="})
		reject(c.flags(id, "POLICY_CHANGE"))
		c.version = "invalid"
		reject(flags)
		entries, err := os.ReadDir(c.journal)
		kitAuditMust(t, err)
		if len(entries) != 0 {
			t.Fatal("invalid audit arguments created journal state")
		}
	})
}

func TestKitRestoreAuditDisjointBeforeEffects(t *testing.T) {
	eachKitAudit(t, func(t *testing.T, c kitAuditCase) {
		id := strings.Repeat("e", 64)
		dest := filepath.Join(c.root, "new")
		nested := filepath.Join(c.journal, "child")
		kitAuditMust(t, os.Mkdir(nested, 0700))
		for _, tc := range []struct{ store, output string }{
			{c.journal, dest}, {nested, dest}, {c.root, dest},
			{c.store, c.journal}, {c.store, nested}, {c.store, c.root},
			{c.store, filepath.Join(nested, "new")},
		} {
			bad := c
			bad.store = tc.store
			bad.owner = filepath.Join(c.root, "absent-key.json")
			var out bytes.Buffer
			err := execute(t.Context(), bad.args(tc.output, c.flags(id, "RECOVERY_DRILL")...), &out)
			if !errors.Is(err, localfs.ErrBoundary) || out.Len() != 0 {
				t.Fatal("audit overlap was not rejected before opening the owner", err)
			}
		}
		entries, err := os.ReadDir(c.journal)
		kitAuditMust(t, err)
		if len(entries) != 1 || entries[0].Name() != "child" {
			t.Fatal("overlap created a lock or record")
		}
		entries, err = os.ReadDir(nested)
		kitAuditMust(t, err)
		if len(entries) != 0 {
			t.Fatal("overlap wrote into the journal subtree")
		}
	})
}

func TestKitRestoreAuditExitCodes(t *testing.T) {
	if kitExitCode(nil) != 0 {
		t.Fatal("success no longer exits zero")
	}
	for _, tc := range []struct {
		err  error
		code string
		exit int
	}{
		{recoveryaudit.ErrUnconfirmed, "AUDIT_UNCONFIRMED", 7},
		{errors.Join(recoveryaudit.ErrUnconfirmed, os.ErrPermission), "AUDIT_UNCONFIRMED", 7},
		{context.Canceled, "CANCELED", 1},
		{os.ErrExist, "CONFLICT", 1},
		{filekit.ErrInvalid, "INCOMPLETE_OR_CORRUPT", 1},
		{os.ErrNotExist, "UNAVAILABLE", 1},
	} {
		if kitExitCode(tc.err) != tc.exit || kitFailureCode(tc.err) != tc.code {
			t.Fatalf("unexpected CLI mapping for %s", tc.code)
		}
	}
}
