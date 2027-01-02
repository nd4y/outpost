package worker

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/storage"
)

type pauseReserveFixture struct {
	*Worker
	signer ed25519.PrivateKey
	base   command.Envelope
}

func newPauseReserveFixture(t *testing.T) *pauseReserveFixture {
	t.Helper()
	f := newFixture(t)
	w := f.nodes[0]
	service, signer := key(t)
	c := f.cfg
	c.Node = w.node
	c.Domains = []control.Domain{f.domain}
	// No network peers are needed for exercising the local control journal.
	c.Domains[0].Placement.Edges = nil
	tenant := storage.Hash([]byte("tenant"))
	domain := f.domain.Trust.Domain
	grant, err := command.SignAuthority(command.Authority{
		Format: command.AuthorityFormat, Service: service, Node: w.node, Tenant: tenant,
		Domain: domain, Repository: f.domain.Trust.Repository, WriterEpoch: f.domain.Trust.Epoch, AuthorityEpoch: 1,
		Kinds: []string{"pause", "resume", "scrub"}, NotBefore: c.NotBefore, ExpiresUnix: c.ExpiresUnix,
	}, f.owner)
	must(t, err)
	c.Commands = []json.RawMessage{grant}
	raw, err := control.Sign(c, f.owner)
	must(t, err)
	must(t, w.Accept(t.Context(), raw))
	base := command.Envelope{
		Format: command.EnvelopeFormat, Actor: storage.Hash([]byte("operator")), Service: command.Identity(service),
		Node: w.node, ConfigurationDigest: storage.Hash(raw), AdmittedUnix: c.NotBefore + 1,
		Request: command.Request{Reason: "OPERATOR_REQUEST", Tenant: tenant, Domain: domain,
			Authority: grant, ExpectedRevision: c.Revision, ExpiresUnix: c.ExpiresUnix},
	}
	return &pauseReserveFixture{w, signer, base}
}

func (f *pauseReserveFixture) envelope(kind string, sequence int) command.Envelope {
	env := f.base
	env.Sequence = uint64(sequence)
	env.Request.Kind = kind
	env.Request.Operation = storage.Hash([]byte(kind + "/" + strconv.Itoa(sequence)))
	if kind == "scrub" {
		env.Request.Generation = storage.Hash([]byte("generation"))
	}
	return env
}

func (f *pauseReserveFixture) sign(t *testing.T, env command.Envelope) []byte {
	t.Helper()
	raw, err := command.SignEnvelope(env, f.owner, f.signer)
	must(t, err)
	return raw
}

// Build the historical records with authentic envelope digests and node
// receipts in one signed state write. Only the boundary operations below
// need individual command files, admission, execution and replay.
func (f *pauseReserveFixture) seed(t *testing.T, total int) {
	t.Helper()
	now := time.Now().Unix()
	c := newControls(f.node)
	for sequence := 1; sequence <= total; sequence++ {
		kind := "resume"
		if sequence > maxCommands {
			kind = "pause"
			c.Domains[f.base.Request.Domain] = true
		}
		env := f.envelope(kind, sequence)
		raw := f.sign(t, env)
		c.Revision++
		c.Applied = c.Revision
		c.Sequences[env.Service] = env.Sequence
		op := CommandRecord{
			Tenant: env.Request.Tenant, Envelope: storage.Hash(raw), Service: env.Service,
			Sequence: env.Sequence, Domain: env.Request.Domain, Kind: kind, StartedUnix: now, Revision: c.Revision,
		}
		ack, err := f.commandResult(raw, env, op, "COMPLETE", "")
		must(t, err)
		op.Ack = ack
		c.Operations[env.Request.Operation] = op
	}
	must(t, f.update(t.Context(), func(s *Status) error {
		s.Controls = c
		return nil
	}))
}

func (f *pauseReserveFixture) reopen(t *testing.T) *Worker {
	t.Helper()
	other, err := Open(Options{Directory: f.dir, Node: f.node, Owner: f.owner, Certificate: f.cert, Roots: f.roots})
	must(t, err)
	t.Cleanup(func() { other.Close() })
	return other
}

func TestWorkerPauseReserveExpiredThenCurrentAcrossRestart(t *testing.T) {
	f := newPauseReserveFixture(t)
	ctx := t.Context()
	f.seed(t, maxCommands-1)
	resume := f.sign(t, f.envelope("resume", maxCommands))
	resumed, err := f.ExecuteCommand(ctx, resume)
	must(t, err)
	if verifyWorkerAck(t, f.Worker, resume, resumed).State != "COMPLETE" {
		t.Fatal("last ordinary slot unusable")
	}
	w := f.reopen(t)
	for _, kind := range []string{"resume", "scrub"} {
		raw := f.sign(t, f.envelope(kind, maxCommands+1))
		if ack, err := w.ExecuteCommand(ctx, raw); !errors.Is(err, ErrCapacity) || len(ack) != 0 {
			t.Fatalf("%s used the pause reserve: %v", kind, err)
		}
	}
	expired := f.envelope("pause", maxCommands+1)
	expired.Request.ExpiresUnix = expired.AdmittedUnix + 1
	stale := f.sign(t, expired)
	negative, err := w.ExecuteCommand(ctx, stale)
	must(t, err)
	if ack := verifyWorkerAck(t, w, stale, negative); ack.State != "FAILED" || ack.ErrorCode != "COMMAND_EXPIRED" {
		t.Fatal("expired pause was not durably refused")
	}
	current := f.envelope("pause", maxCommands+2)
	foreign := current
	foreign.Request.Domain = storage.Hash([]byte("unauthorized domain"))
	// The signer cannot extend the owner's grant by changing the domain.
	foreign.Signature = nil
	body, err := json.Marshal(foreign)
	must(t, err)
	foreign.Signature = ed25519.Sign(f.signer, append([]byte(command.EnvelopeFormat+"\x00"), body...))
	wrong, err := json.Marshal(foreign)
	must(t, err)
	if ack, err := w.ExecuteCommand(ctx, wrong); !errors.Is(err, ErrDenied) || len(ack) != 0 {
		t.Fatal("foreign domain admitted", err)
	}
	s, err := w.Status(ctx)
	must(t, err)
	if len(s.Controls.Operations) != maxCommands+1 || len(s.Controls.Domains) != 0 || s.Controls.Revision != maxCommands+1 {
		t.Fatal("expired or unauthorized pause changed holds")
	}
	pause := f.sign(t, current)
	cut := errors.New("stop after durable pause intent")
	w.Fault = func(point string) error {
		if point == "worker-command-intent-durable" {
			return cut
		}
		return nil
	}
	if ack, err := w.ExecuteCommand(ctx, pause); !errors.Is(err, cut) || len(ack) != 0 {
		t.Fatal("interrupted intent returned success", err)
	}
	w = f.reopen(t)
	s, err = w.Status(ctx)
	must(t, err)
	if !s.Controls.Domains[current.Request.Domain] || s.Controls.Applied == s.Controls.Revision || len(s.Controls.Operations[current.Request.Operation].Ack) != 0 {
		t.Fatal("lost or falsely acknowledged the durable hold")
	}
	accepted, err := w.ExecuteCommand(ctx, pause)
	must(t, err)
	if ack := verifyWorkerAck(t, w, pause, accepted); ack.State != "COMPLETE" || ack.ControlRevision != maxCommands+2 {
		t.Fatal("current pause did not settle once after the expired pause")
	}
	w = f.reopen(t)
	changed := current
	changed.Actor = storage.Hash([]byte("different actor"))
	if ack, err := w.ExecuteCommand(ctx, f.sign(t, changed)); !errors.Is(err, ErrDenied) || len(ack) != 0 {
		t.Fatal("changed envelope reused the operation", err)
	}
	for _, replay := range []struct{ raw, ack []byte }{{resume, resumed}, {stale, negative}, {pause, accepted}} {
		got, err := w.ExecuteCommand(ctx, replay.raw)
		must(t, err)
		if !bytes.Equal(got, replay.ack) {
			t.Fatal("historical signed acknowledgement changed")
		}
	}
	s, err = w.Status(ctx)
	must(t, err)
	if len(s.Controls.Operations) != maxCommands+2 || !s.Controls.Domains[current.Request.Domain] ||
		s.Controls.Applied != maxCommands+2 || s.Controls.Revision != s.Controls.Applied {
		t.Fatal("replay changed admission or applied the pause twice")
	}
}

func TestWorkerPauseReserveLastSlotAndSignedHistoryBounds(t *testing.T) {
	if maxCommands != 2048 || command.EmergencyPauseSlots != 32 {
		t.Fatal("ordinary or emergency command limit changed")
	}
	f := newPauseReserveFixture(t)
	ctx := t.Context()
	const full = maxCommands + command.EmergencyPauseSlots
	f.seed(t, full-1)
	last := f.envelope("pause", full)
	raw := f.sign(t, last)
	ack, err := f.ExecuteCommand(ctx, raw)
	must(t, err)
	if verifyWorkerAck(t, f.Worker, raw, ack).State != "COMPLETE" {
		t.Fatal("last reserved slot unavailable")
	}
	w := f.reopen(t)
	for _, kind := range []string{"pause", "resume"} {
		if got, err := w.ExecuteCommand(ctx, f.sign(t, f.envelope(kind, full+1))); !errors.Is(err, ErrCapacity) || len(got) != 0 {
			t.Fatal("command history exceeded its bound", kind, err)
		}
	}
	got, err := w.ExecuteCommand(ctx, raw)
	must(t, err)
	if !bytes.Equal(got, ack) {
		t.Fatal("full history lost the last acknowledgment")
	}
	s, err := w.Status(ctx)
	must(t, err)
	c := s.Controls
	if len(c.Operations) != full {
		t.Fatal("wrong durable history size")
	}
	// Re-sign each malformed history to isolate the structural checks.
	record := c.Operations[last.Request.Operation]
	altered := record
	altered.Kind = "resume"
	c.Operations[last.Request.Operation] = altered
	must(t, w.signControls(c))
	if !errors.Is(w.validateControls(c), ErrDenied) {
		t.Fatal("ordinary commands occupied the signed pause reserve")
	}
	c.Operations[last.Request.Operation] = record
	c.Operations[storage.Hash([]byte("extra pause"))] = record
	must(t, w.signControls(c))
	if !errors.Is(w.validateControls(c), ErrDenied) {
		t.Fatal("signed history exceeded the emergency ceiling")
	}
}
