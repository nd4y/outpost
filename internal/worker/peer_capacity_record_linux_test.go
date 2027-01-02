package worker

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/storage"
)

func TestPeerCapacityDiagnosticRequiresCurrentSignedAttempt(t *testing.T) {
	public, private := key(t)
	_, foreign := key(t)
	id := func(name string) string { return storage.Hash([]byte(name)) }
	job := control.Job{Operation: id("operation"), Kind: "pull", Executor: id("local"), Peer: id("remote"),
		PeerRevision: 3, Domain: id("domain"), Generation: id("generation")}
	state := JobState{Job: job, Binding: binding(job), Phase: "BLOCKED", ErrorCode: "CAPACITY_BLOCKED", Attempts: 2, UpdatedUnix: 100}
	status := Status{Node: job.Executor, Revision: 4}
	// Each category fits separately. Only the combined peak is one byte over.
	peak := diskbudget.PeakError{
		Required:  diskbudget.Peak{Data: 8192, Spool: 4096},
		Available: diskbudget.Peak{Data: 9000, Spool: 5000},
		Shared:    12287,
	}
	record := peerCapacityRecord{Format: peerCapacityFormat, Revision: status.Revision, Binding: state.Binding,
		Attempt: state.Attempts, Updated: state.UpdatedUnix, Peak: peak}
	encode := func(r peerCapacityRecord) []byte {
		t.Helper()
		raw, err := json.Marshal(r)
		must(t, err)
		return raw
	}
	sign := func(r peerCapacityRecord, signer ed25519.PrivateKey) peerCapacityRecord {
		r.Signature = ed25519.Sign(signer, append([]byte(peerCapacityFormat+"\x00"), encode(r)...))
		return r
	}
	signed := sign(record, private)
	if got, ok := peerCapacityFromRecord(encode(signed), public, status, job.Operation, state); !ok || got != peak {
		t.Fatal("current signed shared-space shortfall lost")
	}
	reject := func(label string, r peerCapacityRecord, s Status, op string, j JobState) {
		t.Helper()
		if got, ok := peerCapacityFromRecord(encode(r), public, s, op, j); ok || got != (diskbudget.PeakError{}) {
			t.Fatalf("capacity diagnostic survived %s", label)
		}
	}
	reject("missing signature", record, status, job.Operation, state)
	reject("foreign signature", sign(record, foreign), status, job.Operation, state)
	corrupt := sign(record, private)
	corrupt.Signature[0] ^= 1
	reject("altered signature", corrupt, status, job.Operation, state)
	changed := signed
	changed.Peak.Shared--
	reject("changed signed amount", changed, status, job.Operation, state)
	reject("wrong operation key", signed, status, id("other"), state)
	next := status
	next.Revision++
	reject("new revision", signed, next, job.Operation, state)
	next = status
	next.Rejected = map[string]string{job.Operation: "OPERATION_CONFLICT"}
	reject("rejected operation", signed, next, job.Operation, state)

	for _, test := range []struct {
		name string
		edit func(*JobState)
	}{
		{"later attempt", func(j *JobState) { j.Attempts++ }},
		{"new observation", func(j *JobState) { j.UpdatedUnix++ }},
		{"different operation", func(j *JobState) { j.Job.Operation = id("other"); j.Binding = binding(j.Job) }},
		{"changed generation", func(j *JobState) { j.Job.Generation = id("new") }},
		{"queued retry", func(j *JobState) { j.Phase = "QUEUED" }},
		{"different cause", func(j *JobState) { j.ErrorCode = "POLICY_BLOCKED" }},
		{"existing receipt", func(j *JobState) { j.Receipt = json.RawMessage("{}") }},
	} {
		j := state
		test.edit(&j)
		reject(test.name, signed, status, j.Job.Operation, j)
	}

	// Sign these inputs afresh so that signature failure cannot mask an
	// invalid estimate or acceptance of the equality boundary.
	for _, test := range []struct {
		name string
		edit func(*peerCapacityRecord)
	}{
		{"unknown format", func(r *peerCapacityRecord) { r.Format = "unknown" }},
		{"exact fit", func(r *peerCapacityRecord) { r.Peak.Shared++ }},
		{"zero estimate", func(r *peerCapacityRecord) { r.Peak = diskbudget.PeakError{} }},
		{"negative availability", func(r *peerCapacityRecord) { r.Peak.Available.Data = -1 }},
		{"negative shared space", func(r *peerCapacityRecord) { r.Peak.Shared = -1 }},
		{"excessive requirement", func(r *peerCapacityRecord) { r.Peak.Required.Spool = 1<<60 + 1 }},
	} {
		r := record
		test.edit(&r)
		reject(test.name, sign(r, private), status, job.Operation, state)
	}
}
