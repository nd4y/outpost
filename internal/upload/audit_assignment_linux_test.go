package upload

import (
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/readback"
	"github.com/nd4y/outpost/internal/storage"
)

func TestAuditDefersPublicationUntilAssignedPartsFinish(t *testing.T) {
	own := Task{
		Part:   generation.Object{ID: "part-a", Bytes: 4},
		Object: generation.Object{ID: "object-a", Bytes: 8},
	}
	peer := Task{
		Part:   generation.Object{ID: "part-b", Bytes: 4},
		Object: generation.Object{ID: "object-b", Bytes: 8},
	}
	j := Journal{worker: "local", plan: Plan{
		Assignment: BalancedAssignment,
		Workers:    []Worker{{ID: "local"}, {ID: "peer"}},
		slots:      map[string]int{own.Part.ID: 0, peer.Part.ID: 1},
	}}
	tasks := []Task{own, peer}
	state := State{Parts: map[string]Progress{own.Part.ID: {Attempts: 1}}}
	check := func(name string, audit *cloudAudit, round int64, want bool) {
		t.Helper()
		if got := j.assignmentReady(tasks, state, audit, round); got != want {
			t.Errorf("%s: round %d ready = %t, want %t", name, round, got, want)
		}
	}

	check("pending intent", nil, 0, false)
	id := own.Object.ID
	audit := &cloudAudit{
		maxAge:      3600,
		blobs:       map[string]storage.Blob{id: {Object: own.Object}},
		proofs:      map[string]blobEvidence{},
		skipChecked: map[string]bool{},
	}
	now := time.Now().Unix()
	fresh := blobEvidence{Record: readback.Record{Bytes: own.Object.Bytes, ObservedUnix: now - 10}, Reused: true}
	audit.proofs[id] = fresh
	check("unchecked descriptor", audit, 0, false)
	audit.skipChecked[id] = true
	check("checked descriptor and fresh proof", audit, 0, true)
	check("new assignment has no proof", audit, 1, false)
	stale := fresh
	stale.ObservedUnix = now - 2*audit.maxAge
	audit.proofs[id] = stale
	check("expired proof", audit, 0, false)
	wrongSize := fresh
	wrongSize.Bytes = own.Part.Bytes
	audit.proofs[id] = wrongSize
	check("part size instead of object size", audit, 0, false)
	delete(audit.proofs, id)
	check("invalidated proof", audit, 0, false)

	state.Parts[own.Part.ID] = Progress{Attempts: 1, Complete: true}
	check("only peer pending", nil, 0, true)
	check("only peer pending with audit", audit, 0, true)
	check("peer part reassigned locally", nil, 1, false)
}
