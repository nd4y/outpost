// Package upload runs cached signed upload plans without a live coordinator.
package upload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

const Format = "outpost-external-plan-1"
const MaxPlan = 16 << 20
const MaxTasks = 32768
const MaxWorkerWeight = 4

var ErrDenied = errors.New("upload plan or worker denied")
var ErrConflict = errors.New("upload journal binding conflict")

type Worker struct {
	ID        string            `json:"id"`
	Class     string            `json:"class"`
	PublicKey ed25519.PublicKey `json:"publicKey"`
	Weight    int               `json:"weight,omitempty"`
}

func Identity(key ed25519.PublicKey) string {
	if len(key) != ed25519.PublicKeySize {
		return ""
	}
	raw, e := x509.MarshalPKIXPublicKey(key)
	if e != nil {
		return ""
	}
	return storage.Hash(raw)
}

type Plan struct {
	Assignment     string `json:"assignment,omitempty"`
	slots          map[string]int
	Format         string          `json:"format"`
	Operation      string          `json:"operationId"`
	Generation     string          `json:"generation"`
	Profile        storage.Profile `json:"profile"`
	AllowExternal  bool            `json:"allowExternal"`
	AllowedClasses []string        `json:"allowedClasses"`
	Workers        []Worker        `json:"workers"`
	StartMillis    int64           `json:"startMillis"`
	ExpiresUnix    int64           `json:"expiresUnix"`
	SlotMillis     int64           `json:"slotMillis"`
	Catalog        json.RawMessage `json:"catalog"`
	Blobs          []storage.Blob  `json:"blobs"`
	Delegation     json.RawMessage `json:"delegation,omitempty"`
	MissingRepair  *MissingRepair  `json:"missingRepair,omitempty"`
	Signature      []byte          `json:"signature,omitempty"`
}
type Authority struct {
	Generation generation.Trust
	Planner    ed25519.PublicKey
}
type Task struct {
	Part   generation.Object
	Object generation.Object
	Offset int
}

func (p Plan) policy() error {
	if p.Assignment != "" && (p.Assignment != BalancedAssignment || p.Format != Format) {
		return ErrDenied
	}
	if p.ExpiresUnix > (int64(^uint64(0)>>1)-300000)/1000 {
		return ErrDenied
	}
	if (p.Format != Format && p.Format != DerivedFormat) || p.Format == Format && len(p.Delegation) > 0 || p.Format == DerivedFormat && (len(p.Delegation) == 0 || len(p.Signature) > 0) || !storage.ID(p.Operation) || !p.AllowExternal || p.Profile.Validate() != nil || len(p.Workers) < 1 || len(p.Workers) > 32 || len(p.AllowedClasses) < 1 || len(p.AllowedClasses) > 2 || p.StartMillis < 1 || p.ExpiresUnix <= p.StartMillis/1000 || p.SlotMillis < 500 || p.SlotMillis > 300000 {
		return ErrDenied
	}
	if p.MissingRepair != nil && (p.Format != DerivedFormat || !p.MissingRepair.Valid(p.StartMillis/1000, p.ExpiresUnix)) {
		return ErrDenied
	}
	allowed := map[string]bool{}
	for _, c := range p.AllowedClasses {
		if c != "trusted" && c != "untrusted" || allowed[c] {
			return ErrDenied
		}
		allowed[c] = true
	}
	seen := map[string]bool{}
	for _, w := range p.Workers {
		if !storage.ID(w.ID) || Identity(w.PublicKey) != w.ID || seen[w.ID] || !allowed[w.Class] ||
			w.Weight < 0 || w.Weight > MaxWorkerWeight || p.Assignment == BalancedAssignment && w.Weight > 1 || w.Class == "untrusted" && p.Profile.CredentialScope != "namespace" {
			return ErrDenied
		}
		seen[w.ID] = true
	}
	return nil
}
func (p Plan) Tasks() ([]Task, error) {
	tasks := []Task{}
	seen := map[string]generation.Object{}
	for _, blob := range p.Blobs {
		if e := blob.Validate(p.Profile.MaxObjectBytes); e != nil {
			return nil, e
		}
		offset := 0
		for _, part := range blob.Parts {
			known, ok := seen[part.ID]
			if ok && known != part {
				return nil, ErrDenied
			}
			if !ok {
				tasks = append(tasks, Task{part, blob.Object, offset})
				seen[part.ID] = part
			}
			offset += part.Bytes
			if len(tasks) > MaxTasks {
				return nil, ErrDenied
			}
		}
	}
	return tasks, nil
}
func (p Plan) validate(a Authority) error {
	if p.policy() != nil || len(a.Planner) != ed25519.PublicKeySize || !storage.ID(p.Generation) || storage.Hash(p.Catalog) != p.Generation || p.Profile.Namespace != storage.Hash([]byte(a.Generation.Domain+"/"+a.Generation.Repository)) {
		return ErrDenied
	}
	refs, e := generation.Dependencies(p.Catalog, a.Generation)
	if e != nil {
		return e
	}
	if len(refs) != len(p.Blobs) {
		return ErrDenied
	}
	for i, ref := range refs {
		if p.Blobs[i].Object != ref {
			return ErrDenied
		}
	}
	tasks, e := p.Tasks()
	if e != nil || p.MissingRepair == nil {
		return e
	}
	for _, task := range tasks {
		if task.Part.ID == p.MissingRepair.Part {
			return nil
		}
	}
	return ErrDenied
}
func Build(ctx context.Context, source *generation.Replica, id string, p Plan, planner ed25519.PrivateKey) ([]byte, error) {
	// Policy is checked before reading or describing source payloads.
	if source == nil || !buildAllowed(source.Trust(), p, planner) {
		return nil, ErrDenied
	}
	raw, e := source.Catalog(ctx, id)
	if e != nil {
		return nil, e
	}
	return buildCatalogPlan(ctx, source.Trust(), id, raw, p, planner, func(ctx context.Context, ref generation.Object) ([]byte, error) {
		return source.ReadObject(ctx, id, ref)
	})
}

// BuildFromCatalog signs a selected materialized catalog without opening a
// mutable replica index. A plan is not evidence that a worker holds its closure.
func BuildFromCatalog(ctx context.Context, trust generation.Trust, id string, raw []byte, p Plan, planner ed25519.PrivateKey, fetch func(context.Context, generation.Object) ([]byte, error)) ([]byte, error) {
	if !buildAllowed(trust, p, planner) || fetch == nil {
		return nil, ErrDenied
	}
	return buildCatalogPlan(ctx, trust, id, raw, p, planner, fetch)
}

// A new multi-worker assignment must leave 10 seconds of the 120 second
// failover target for detecting the handoff and starting the next request.
// A single executor has no failover target. Preserve all historical leases:
// this is an issuance check, never a reinterpretation of signed bytes.
const handoffSpanMillis = int64(110000)

// longestOwnerRun bounds consecutive slots across every part's starting
// offset and every possible rendezvous order. Each tier in owner is a
// subsequence of the previous tier. While both contain multiple workers,
// the last worker of one tier cannot also be first in the next. Only a
// unique heaviest worker has a single-worker tail. It can touch the same
// worker on one side of that tail, but not both: its heaviest competitor
// comes either before it in both multi-worker tiers or after it in both.
func (p Plan) longestOwnerRun() int64 {
	if len(p.Workers) < 2 {
		return 0
	}
	var first, second int
	for _, w := range p.Workers {
		weight := max(1, w.Weight)
		if weight > first {
			first, second = weight, first
		} else if weight > second {
			second = weight
		}
	}
	return int64(first-second) + 1
}

// Call only after policy has checked the slot and weight bounds. The
// publication assignment always rotates after one slot.
func (p Plan) withinHandoffBudget() bool {
	return p.SlotMillis*p.longestOwnerRun() <= handoffSpanMillis
}

func buildAllowed(trust generation.Trust, p Plan, planner ed25519.PrivateKey) bool {
	return p.Format == Format && p.policy() == nil && p.withinHandoffBudget() && len(planner) == ed25519.PrivateKeySize &&
		p.Profile.Namespace == storage.Hash([]byte(trust.Domain+"/"+trust.Repository))
}

func buildCatalogPlan(ctx context.Context, trust generation.Trust, id string, raw []byte, p Plan, planner ed25519.PrivateKey, fetch func(context.Context, generation.Object) ([]byte, error)) ([]byte, error) {
	if !storage.ID(id) || storage.Hash(raw) != id {
		return nil, ErrDenied
	}
	p.Generation = id
	p.Signature = nil
	p.Catalog = raw
	refs, e := generation.Dependencies(raw, trust)
	if e != nil {
		return nil, e
	}
	if e = preflightPlan(p, refs); e != nil {
		return nil, e
	}
	p.Blobs = make([]storage.Blob, 0, len(refs))
	for _, ref := range refs {
		blob, e := describeObject(ctx, ref, p.Profile.MaxObjectBytes, fetch)
		if e != nil {
			return nil, e
		}
		p.Blobs = append(p.Blobs, blob)
	}
	a := Authority{trust, planner.Public().(ed25519.PublicKey)}
	if e = p.validate(a); e != nil {
		return nil, e
	}
	unsigned, e := json.Marshal(p)
	if e != nil || len(unsigned) > MaxPlan-128 {
		return nil, ErrDenied
	}
	p.Signature = ed25519.Sign(planner, append([]byte(Format+"\x00"), unsigned...))
	return json.Marshal(p)
}

// An unsplit immutable object already has its exact digest and length in the
// authenticated catalog. Planning is not a fresh source integrity observation.
// Multipart maps still require actual bytes to determine each part digest.
func describeReference(ctx context.Context, source *generation.Replica, id string, ref generation.Object, limit int) (storage.Blob, error) {
	return describeObject(ctx, ref, limit, func(ctx context.Context, ref generation.Object) ([]byte, error) {
		return source.ReadObject(ctx, id, ref)
	})
}

func describeObject(ctx context.Context, ref generation.Object, limit int, fetch func(context.Context, generation.Object) ([]byte, error)) (storage.Blob, error) {
	if e := ctx.Err(); e != nil {
		return storage.Blob{}, e
	}
	if ref.Bytes <= limit {
		return storage.Blob{Format: storage.BlobFormat, Object: ref, Parts: []generation.Object{ref}}, nil
	}
	data, e := fetch(ctx, ref)
	if e != nil {
		return storage.Blob{}, e
	}
	return storage.Describe(ref, data, limit)
}
func Verify(raw []byte, a Authority) (Plan, error) {
	var p Plan
	if storage.Decode(raw, &p, MaxPlan) != nil || len(a.Planner) != ed25519.PublicKeySize {
		return p, ErrDenied
	}
	if p.Format == DerivedFormat {
		return p, verifyDerived(raw, p, a)
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return p, ErrDenied
	}
	signature := append([]byte(nil), p.Signature...)
	p.Signature = nil
	unsigned, e := json.Marshal(p)
	p.Signature = signature
	if e != nil || !ed25519.Verify(a.Planner, append([]byte(Format+"\x00"), unsigned...), signature) {
		return p, ErrDenied
	}
	if e = p.validate(a); e != nil {
		return p, e
	}
	if p.Assignment == BalancedAssignment {
		tasks, err := p.Tasks()
		if err != nil {
			return p, err
		}
		p.slots = balancedSlots(tasks, len(p.Workers))
	}
	return p, nil
}
func (p Plan) worker(id string) (Worker, bool) {
	for _, w := range p.Workers {
		if w.ID == id {
			return w, true
		}
	}
	return Worker{}, false
}
func (p Plan) round(now time.Time) (int64, time.Time) {
	round := (now.UnixMilli() - p.StartMillis) / p.SlotMillis
	if round < 0 {
		round = 0
	}
	return round, time.UnixMilli(p.StartMillis + (round+1)*p.SlotMillis)
}
func (p Plan) owner(object string, round int64) string {
	// Publication remains a single independent assignment for the catalog.
	if p.Assignment == BalancedAssignment && object != "publication" {
		slot, ok := p.slots[object]
		if !ok || round < 0 || slot >= len(p.Workers) {
			return ""
		}
		return p.Workers[(slot+int(round%int64(len(p.Workers))))%len(p.Workers)].ID
	}
	// A validated unbalanced plan with one worker cannot rotate.
	// Balanced plans above must still reject objects absent from the slot map.
	if len(p.Workers) == 1 {
		return p.Workers[0].ID
	}
	type rankedWorker struct {
		id, rank string
		weight   int
	}
	workers := make([]rankedWorker, 0, len(p.Workers))
	maxWeight, total := 1, 0
	for _, w := range p.Workers {
		weight := max(1, w.Weight)
		workers = append(workers, rankedWorker{w.ID, storage.Hash([]byte(p.Operation + "/" + object + "/" + w.ID)), weight})
		maxWeight = max(maxWeight, weight)
		total += weight
	}
	sort.Slice(workers, func(i, j int) bool {
		return workers[i].rank > workers[j].rank
	})
	if maxWeight == 1 || object == "publication" {
		return workers[int(round%int64(len(workers)))].id
	}
	// Each part enters the same bounded weighted cycle at its own offset.
	// Interleaving tiers gives all workers a slot even when a heavier worker fails.
	digest := sha256.Sum256([]byte(p.Operation + "/weight/" + object))
	period := uint64(total)
	slot := (binary.BigEndian.Uint64(digest[:8])%period + uint64(round)%period) % period
	for tier := 1; tier <= maxWeight; tier++ {
		for _, w := range workers {
			if w.weight >= tier {
				if slot == 0 {
					return w.id
				}
				slot--
			}
		}
	}
	return "" // unreachable for a valid, nonempty worker set
}
func sameTrust(a, b generation.Trust) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}
