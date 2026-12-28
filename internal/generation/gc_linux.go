package generation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
)

// The first explicit maintenance operation upgrades the local state to v3.
// Older writers must refuse this state rather than recalculate a frozen GC set.
// Wire catalogs, file kits and independent recovery payloads remain unchanged.
const MaintenanceStateFormat = "outpost-replica-state-3"
const MaintenancePlanFormat = "outpost-gc-plan-1"

type gcRecord struct {
	Retired []retiredCatalog    `json:"retired,omitempty"`
	Plan    string              `json:"plan"`
	Result  *MaintenanceReceipt `json:"result,omitempty"`
}
type gcPlan struct {
	Format   string   `json:"format"`
	Permit   string   `json:"permit"`
	Objects  []Object `json:"objects"`
	Catalogs []string `json:"catalogs"`
}

// MaintenanceReceipt is a historical outcome, not fresh verification or proof
// of physical erasure. Absent counts include candidates removed before retry.
type MaintenanceReceipt struct {
	Operation         string `json:"operation"`
	Permit            string `json:"permit"`
	CandidateObjects  int    `json:"candidateObjects"`
	AbsentObjects     int    `json:"absentObjects"`
	ProtectedObjects  int    `json:"protectedObjects"`
	CandidateCatalogs int    `json:"candidateCatalogs"`
	AbsentCatalogs    int    `json:"absentCatalogs"`
	ProtectedCatalogs int    `json:"protectedCatalogs"`
	CompletedUnix     int64  `json:"completedUnix"`
}

func (r MaintenanceReceipt) valid(op, permit string) bool {
	return r.Operation == op && r.Permit == permit && r.CompletedUnix > 0 &&
		r.CandidateObjects >= 0 && r.CandidateObjects <= MaxObjects*4 && r.AbsentObjects >= 0 && r.ProtectedObjects >= 0 && r.AbsentObjects <= r.CandidateObjects && r.ProtectedObjects == r.CandidateObjects-r.AbsentObjects &&
		r.CandidateCatalogs >= 0 && r.CandidateCatalogs <= MaxGenerations*4 && r.AbsentCatalogs >= 0 && r.ProtectedCatalogs >= 0 && r.AbsentCatalogs <= r.CandidateCatalogs && r.ProtectedCatalogs == r.CandidateCatalogs-r.AbsentCatalogs
}

func (r MaintenanceReceipt) Validate() error {
	if !validID(r.Operation) || !validID(r.Permit) || !r.valid(r.Operation, r.Permit) {
		return ErrInvalid
	}
	return nil
}
func (r *Replica) MaintenanceResult(ctx context.Context, operation string) (MaintenanceReceipt, error) {
	var out MaintenanceReceipt
	if !validID(operation) {
		return out, ErrInvalid
	}
	e := r.locked(ctx, func(s *state) error {
		record, ok := s.GC[operation]
		if !ok {
			return ErrMigrationRequired
		}
		if record.Result == nil {
			return ErrIncomplete
		}
		out = *record.Result
		return nil
	})
	return out, e
}
func gcName(op string) string { return "gc-" + op + ".json" }

func decodeGCPlan(raw []byte, permit, expected string) (gcPlan, error) {
	var plan gcPlan
	if expected != "" && Hash(raw) != expected || canonical(raw, &plan, MaxState) != nil || plan.Format != MaintenancePlanFormat || plan.Permit != permit || len(plan.Objects) > MaxObjects*4 || len(plan.Catalogs) > MaxGenerations*4 {
		return plan, ErrInvalid
	}
	last := ""
	for _, ref := range plan.Objects {
		if !validID(ref.ID) || ref.ID <= last || ref.Bytes < 1 || ref.Bytes > MaxObject {
			return plan, ErrInvalid
		}
		last = ref.ID
	}
	last = ""
	for _, id := range plan.Catalogs {
		if !validID(id) || id <= last {
			return plan, ErrInvalid
		}
		last = id
	}
	return plan, nil
}

func (r *Replica) gcDirectory(directory string, limit int) ([]os.DirEntry, error) {
	f, e := r.root.Open(directory)
	if e != nil {
		return nil, e
	}
	entries, re := f.ReadDir(limit + 1)
	if e := f.Close(); e != nil {
		return nil, e
	}
	if (re != nil && !errors.Is(re, io.EOF)) || len(entries) > limit {
		return nil, ErrInvalid
	}
	return entries, nil
}

// A newer writer may have made a catalog durable just before losing the
// index update. Its closure is unknown even on replay of an older GC plan.
// Check before changing the ledger or unlinking any payload. A replay never
// adds these entries to its frozen set of candidates.
func (r *Replica) checkUnindexedCatalogs(ctx context.Context, s *state) error {
	entries, err := r.gcDirectory("catalogs", MaxGenerations*4)
	if err != nil {
		return err
	}
	for _, item := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := item.Name()
		if _, exists := s.Generations[id]; exists {
			continue
		}
		if !item.Type().IsRegular() || !validID(id) {
			return ErrInvalid
		}
		raw, err := read(r.root, "catalogs/"+id, MaxCatalog)
		if err != nil {
			return err
		}
		if Hash(raw) == id && errors.Is(classifyUnknownCatalog(raw, r.trust), ErrUpgradeRequired) {
			return ErrUpgradeRequired
		}
	}
	return nil
}

func (r *Replica) gcPlan(ctx context.Context, p Permit, digest, expected string, keep map[string]Object, retiring map[string]bool, s *state) (gcPlan, string, error) {
	var plan gcPlan
	b, e := read(r.root, gcName(p.Operation), MaxState)
	if e == nil {
		plan, e = decodeGCPlan(b, digest, expected)
		if e != nil {
			return plan, "", e
		}
		return plan, Hash(b), nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return plan, "", e
	}
	if expected != "" {
		return plan, "", ErrMigrationRequired
	}
	plan = gcPlan{Format: MaintenancePlanFormat, Permit: digest, Objects: []Object{}, Catalogs: []string{}}
	for _, directory := range []string{"objects", "catalogs"} {
		limit := MaxObjects * 4
		if directory == "catalogs" {
			limit = MaxGenerations * 4
		}
		entries, e := r.gcDirectory(directory, limit)
		if e != nil {
			return plan, "", e
		}
		for _, item := range entries {
			if e = ctx.Err(); e != nil {
				return plan, "", e
			}
			if !item.Type().IsRegular() || !validID(item.Name()) {
				return plan, "", ErrInvalid
			}
			if directory == "catalogs" {
				if _, exists := s.Generations[item.Name()]; !exists || retiring[item.Name()] {
					plan.Catalogs = append(plan.Catalogs, item.Name())
				}
				continue
			}
			info, e := item.Info()
			if e != nil {
				return plan, "", e
			}
			if info.Size() < 1 || info.Size() > MaxObject {
				return plan, "", ErrInvalid
			}
			if ref, exists := keep[item.Name()]; exists {
				if int64(ref.Bytes) != info.Size() {
					return plan, "", ErrIncomplete
				}
			} else {
				plan.Objects = append(plan.Objects, Object{ID: item.Name(), Bytes: int(info.Size())})
			}
		}
	}
	sort.Slice(plan.Objects, func(i, j int) bool { return plan.Objects[i].ID < plan.Objects[j].ID })
	sort.Strings(plan.Catalogs)
	b, e = json.Marshal(plan)
	if e != nil {
		return plan, "", e
	}
	if len(b) > MaxState {
		return plan, "", ErrInvalid
	}
	if e = r.write(gcName(p.Operation), b); e != nil {
		return plan, "", e
	}
	if e = r.point("gc-plan-durable"); e != nil {
		return plan, "", e
	}
	return plan, Hash(b), nil
}
