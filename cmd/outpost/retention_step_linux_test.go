package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestRetentionStepBuildCLI(t *testing.T) {
	dir := teststore.Root(t)
	containerMust(t, os.Chmod(dir, 0700))
	path := func(name string) string { return filepath.Join(dir, name) }
	pub, owner := containerKey(t)
	writer, _ := containerKey(t)
	maintenance, key := containerKey(t)
	trust := generation.Trust{
		Domain: storage.Hash([]byte("domain")), Repository: storage.Hash([]byte("repository")),
		Epoch: 1, Writer: writer, Maintenance: maintenance,
	}
	registry, principal, input := registerRetentionCLIPlan(t, dir, trust, owner)
	preview := input.Plan.Request.Preview
	grant, err := generation.SignRetentionProtection(generation.RetentionProtection{
		Format: generation.RetentionProtectionFormat, Action: "HOLD", Node: input.Node,
		Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Operation: storage.Hash([]byte("pin")), Generation: preview.Retire[0],
		Retirement: &generation.RetirementBinding{Node: preview.Window.Node, Operation: preview.Operation},
		NotBefore:  input.Plan.RegisteredUnix - 60, ExpiresUnix: preview.Window.ExpiresUnix,
	}, key)
	containerMust(t, err)
	containerJSON(t, path("input"), input)
	containerJSON(t, path("trust"), trust)
	containerJSON(t, path("owner"), map[string]any{"publicKey": pub})
	containerMust(t, writeNew(path("signed"), grant))
	output := path("команда HOLD.json")
	args := []string{"retention-step-build", "--input", path("input"), "--trust", path("trust"),
		"--owner-public", path("owner"), "--signed", path("signed"), "--output", output}
	result, err := run(t.Context(), args)
	containerMust(t, err)
	info, err := os.Lstat(output)
	containerMust(t, err)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("expected a private regular request file")
	}
	raw, err := os.ReadFile(output)
	containerMust(t, err)
	want, err := json.Marshal(management.RetentionStepRequest{
		Format: "outpost-retention-step-request-1", Node: input.Node, Command: command.Request{
			Operation: input.OperationID, Reason: "OWNER_MAINTENANCE", Tenant: input.Plan.Tenant,
			Domain: trust.Domain, Kind: "retention", ExpectedRevision: input.ExpectedConfigurationRevision,
			Authority: input.Authority, RetentionGrant: grant, ExpiresUnix: input.ExpiresUnix,
		},
	})
	containerMust(t, err)
	if !bytes.Equal(raw, want) {
		t.Fatal("request differs from the exact compact HOLD document")
	}
	summary, err := json.Marshal(result)
	containerMust(t, err)
	var fields map[string]any
	containerMust(t, json.Unmarshal(summary, &fields))
	digest := sha256.Sum256(raw)
	if !reflect.DeepEqual(fields, map[string]any{
		"format": "outpost-retention-step-request-1", "action": "HOLD",
		"operationId": input.OperationID, "digest": hex.EncodeToString(digest[:]),
	}) {
		t.Fatal("unexpected summary fields or digest")
	}
	var step management.RetentionStepRequest
	containerMust(t, json.Unmarshal(raw, &step))
	receipt, err := registry.StageRetentionStep(t.Context(), principal, input.Plan.Tenant, trust.Domain, preview.Operation, step)
	containerMust(t, err)
	if receipt.Plan != preview.Operation || receipt.Operation != input.OperationID {
		t.Fatal("registry staged a different step")
	}

	// A second valid invocation must preserve even unrelated destination bytes.
	sentinel := []byte("existing owner document")
	containerMust(t, os.WriteFile(output, sentinel, 0600))
	if _, err := run(t.Context(), args); err == nil {
		t.Fatal("accepted an occupied destination")
	}
	after, err := os.ReadFile(output)
	containerMust(t, err)
	if !bytes.Equal(after, sentinel) {
		t.Fatal("modified an occupied destination")
	}
	args[len(args)-1] = path("rejected")
	reject := func(name string, bad []string) {
		t.Helper()
		if result, err := run(t.Context(), bad); err == nil || result != nil {
			t.Fatalf("accepted %s", name)
		}
		if _, err := os.Lstat(bad[slices.Index(bad, "--output")+1]); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("created output for %s", name)
		}
	}
	for i := 1; i < len(args); i += 2 {
		reject("duplicate "+args[i], append(slices.Clone(args), args[i], args[i+1]))
	}
	reject("extra hold evidence", append(slices.Clone(args), "--hold", path("signed")))
	reject("private key option", append(slices.Clone(args), "--key", path("owner")))
	containerMust(t, os.Mkdir(path("shared"), 0700))
	containerMust(t, os.Chmod(path("shared"), 0750))
	shared := slices.Clone(args)
	shared[len(shared)-1] = path("shared/request")
	reject("shared output directory", shared)
	containerJSON(t, path("wrong-owner"), map[string]any{"publicKey": writer})
	modified := bytes.Replace(grant, []byte(storage.Hash([]byte("pin"))), []byte(storage.Hash([]byte("other"))), 1)
	containerMust(t, writeNew(path("modified"), modified))
	containerMust(t, writeNew(path("readable"), grant))
	containerMust(t, os.Chmod(path("readable"), 0640))
	doc, err := json.Marshal(input)
	containerMust(t, err)
	containerMust(t, writeNew(path("duplicate"), append([]byte("{\"action\":\"HOLD\","), doc[1:]...)))
	containerMust(t, writeNew(path("unknown"), append([]byte("{\"extra\":true,"), doc[1:]...)))
	for _, tc := range [][2]string{
		{"--owner-public", "wrong-owner"}, {"--signed", "modified"}, {"--signed", "readable"},
		{"--input", "duplicate"}, {"--input", "unknown"},
	} {
		bad := slices.Clone(args)
		bad[slices.Index(args, tc[0])+1] = path(tc[1])
		reject(tc[1], bad)
	}
}

func registerRetentionCLIPlan(t *testing.T, dir string, trust generation.Trust, owner ed25519.PrivateKey) (*management.Registry, management.Principal, management.RetentionStepInput) {
	t.Helper()
	id := func(s string) string { return storage.Hash([]byte(s)) }
	ctx, now := t.Context(), time.Now().Unix()
	service, signer := containerKey(t)
	pub := owner.Public().(ed25519.PublicKey)
	r, err := management.Open(management.Options{Directory: filepath.Join(dir, "registry"), Owner: pub, Signer: signer, Initialize: true})
	containerMust(t, err)
	t.Cleanup(func() { containerMust(t, r.Close()) })
	tenant := id("tenant")
	p := management.Principal{Actor: command.Identity(pub), Roles: []string{"owner"}, Scopes: []management.Scope{{Tenant: tenant, Domain: trust.Domain}}}
	target, _ := containerKey(t)
	survivor, _ := containerKey(t)
	retiring, holder := command.Identity(target), command.Identity(survivor)
	for _, key := range []ed25519.PublicKey{target, survivor} {
		node := command.Identity(key)
		doc, err := management.SignEnrollment(management.Enrollment{
			Format: management.EnrollmentFormat, Tenant: tenant, Node: node, PublicKey: key, Class: "trusted",
			Revision: 1, NotBefore: now - 180, ExpiresUnix: now + 3600,
			Domains: []management.DomainAdmission{{Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch}},
		}, owner)
		containerMust(t, err)
		_, err = r.ApplyEnrollment(ctx, p, id("enroll-"+node), "INITIAL_ENROLLMENT", doc, 0)
		containerMust(t, err)
	}
	authority, err := command.SignAuthority(command.Authority{
		Format: command.AuthorityFormat, Service: service, Tenant: tenant, Node: holder,
		Domain: trust.Domain, Repository: trust.Repository, WriterEpoch: trust.Epoch,
		AuthorityEpoch: 1, Kinds: []string{"retention"}, NotBefore: now - 60, ExpiresUnix: now + 1800,
	}, owner)
	containerMust(t, err)
	planner, _ := containerKey(t)
	for _, node := range []string{retiring, holder} {
		cfg := control.Config{
			Format: control.Format, Node: node, Revision: 1, NotBefore: now - 60, ExpiresUnix: now + 1800,
			Limits: control.Limits{Parallel: 1, AttemptMillis: 1000, PollSeconds: 1, CapacityBytes: 64 << 20,
				ReserveBytes: 8 << 20, SpoolBytes: 16 << 20, TelemetryBytes: 1 << 20},
			Nodes: []policy.Node{{ID: retiring, Class: "trusted"}, {ID: holder, Class: "trusted"}},
			Domains: []control.Domain{{Trust: trust, Planner: planner, RetirementMinimumCopies: 1,
				Placement: policy.Placement{Domain: trust.Domain, AllowedClasses: []string{"trusted"}, Holders: []string{retiring, holder}}}},
		}
		if node == holder {
			cfg.Commands = []json.RawMessage{authority}
		}
		raw, err := control.Sign(cfg, owner)
		containerMust(t, err)
		_, err = r.ApplyConfiguration(ctx, p, tenant, node, management.SignedMutation{
			Operation: id("configure-" + node), Reason: "POLICY_CHANGE", Document: raw, PreviewDigest: storage.Hash(raw),
		})
		containerMust(t, err)
	}
	op := id("hold-command")
	plan, err := r.RegisterRetentionPlan(ctx, p, tenant, trust.Domain, management.RetentionDraftRequest{
		Format: management.RetentionPlanRequestFormat, HoldCommands: []string{op},
		Preview: generation.Permit{
			Format: generation.PermitWindowFormat, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
			Revision: 1, Operation: id("retirement"), Retire: []string{id("generation")},
			Window: &generation.PermitWindow{Node: retiring, StartUnix: now, ExpiresUnix: now + 600},
		},
	})
	containerMust(t, err)
	return r, p, management.RetentionStepInput{
		Format: management.RetentionStepInputFormat, Plan: plan, Authority: authority, ExpectedConfigurationRevision: 1,
		OperationID: op, Action: "HOLD", ExpiresUnix: now + 300, Node: holder,
	}
}
