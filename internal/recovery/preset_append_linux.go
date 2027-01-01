package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

const PresetAppendFormat = "outpost-recovery-preset-append-1"
const profileHistoryFormat = "outpost-recovery-profile-history-1"

// PresetAppendReceipt identifies a local enrollment change. It says nothing
// about key availability or the result of a future restore.
type PresetAppendReceipt struct {
	Format        string `json:"format"`
	Operation     string `json:"operation"`
	Node          string `json:"node"`
	PreviousScope string `json:"previousScope"`
	Scope         string `json:"scope"`
	Added         int    `json:"added"`
	Preserved     int    `json:"preserved"`
	AppliedUnix   int64  `json:"appliedUnix"`
}

type priorOperation struct {
	scope string
	hash  string
}

type presetStep struct {
	Receipt  PresetAppendReceipt `json:"receipt"`
	Terminal map[string]string   `json:"terminal,omitempty"`
}

// Format and Scope retain the original capitalization of profile.json.
// Advancing a profile replaces this one file. It never rewrites an earlier
// operation or stores an owner path in the migration history.
type profileLedger struct {
	Format  string
	Scope   string
	Changes []presetStep `json:"changes,omitempty"`
	Digest  string       `json:"digest,omitempty"`
}

func presetIndex(p Profile) (map[string]Preset, error) {
	if p.Format != ProfileFormat || !storage.ID(p.Node) || p.Volume.Scope != p.Node || !p.Limits.valid() || !filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory || len(p.Presets) == 0 || len(p.Presets) > 64 {
		return nil, ErrInvalid
	}
	presets := map[string]Preset{}
	for _, preset := range p.Presets {
		if !storage.ID(preset.ID) || !storage.ID(preset.Domain) || !storage.ID(preset.Repository) || preset.Epoch == 0 || !filepath.IsAbs(preset.OwnerFile) || filepath.Clean(preset.OwnerFile) != preset.OwnerFile {
			return nil, ErrInvalid
		}
		if _, ok := presets[preset.ID]; ok {
			return nil, ErrInvalid
		}
		presets[preset.ID] = preset
	}
	return presets, nil
}

func prefixScope(p Profile, length int) string {
	p.Presets = p.Presets[:length]
	return digest(p)
}

func appendOperation(previous, current string) string {
	return storage.Hash([]byte(PresetAppendFormat + "\x00" + previous + current))
}

func (x *Executor) readLedger() (profileLedger, error) {
	var saved profileLedger
	raw, e := x.journal.Read("profile.json")
	if e != nil {
		return saved, e
	}
	if storage.Decode(raw, &saved, 1<<20) != nil || saved.Scope != x.scope {
		return saved, ErrConflict
	}
	history := map[string]priorOperation{}
	switch saved.Format {
	case ProfileFormat:
		if len(saved.Changes) != 0 || saved.Digest != "" {
			return saved, ErrConflict
		}
	case profileHistoryFormat:
		h := saved.Digest
		saved.Digest = ""
		if !storage.ID(h) || digest(saved) != h || len(saved.Changes) < 1 || len(saved.Changes) >= len(x.profile.Presets) {
			return saved, ErrConflict
		}
		saved.Digest = h
		end := len(x.profile.Presets)
		remaining := 0
		for i := len(saved.Changes) - 1; i >= 0; i-- {
			step := saved.Changes[i]
			r := step.Receipt
			if r.Format != PresetAppendFormat || r.Node != x.profile.Node || r.Added < 1 || r.Added >= end || r.AppliedUnix < 1 ||
				r.PreviousScope != prefixScope(x.profile, end-r.Added) || r.Scope != prefixScope(x.profile, end) ||
				r.Operation != appendOperation(r.PreviousScope, r.Scope) || r.Preserved < len(step.Terminal) || r.Preserved > maxOperations ||
				(i < len(saved.Changes)-1 && (r.Preserved != remaining || r.AppliedUnix > saved.Changes[i+1].Receipt.AppliedUnix)) {
				return saved, ErrConflict
			}
			for id, hash := range step.Terminal {
				if !storage.ID(id) || !storage.ID(hash) || history[id].scope != "" {
					return saved, ErrConflict
				}
				history[id] = priorOperation{scope: r.PreviousScope, hash: hash}
			}
			remaining = r.Preserved - len(step.Terminal)
			end -= r.Added
		}
		if remaining != 0 {
			return saved, ErrConflict
		}
	default:
		return saved, ErrConflict
	}
	x.profileDigest = storage.Hash(raw)
	x.history = history
	return saved, nil
}

// Recheck under the same output admission lock as reservations, publication
// and cancellation. An executor opened before a transition must not commit
// a late request from the previous profile.
func (x *Executor) guardProfile(ctx context.Context) error {
	if e := x.guard(ctx); e != nil {
		return e
	}
	if x.profileDigest == "" {
		return nil
	} // Only while OpenExecutor is validating the mount.
	b, e := x.journal.Read("profile.json")
	if e != nil {
		return e
	}
	if storage.Hash(b) != x.profileDigest {
		return ErrConflict
	}
	return nil
}

func (x *Executor) boundOperation(op operation) bool {
	if prior, ok := x.history[op.Request.Operation]; ok {
		return prior.scope == op.Scope && prior.hash == op.Digest && (op.Phase == "COMPLETE" || op.Phase == "STOPPED")
	}
	return op.Scope == x.scope
}

// AppendPresets allows a strict suffix of new domain/repository/epoch
// mappings. The owner selects both private profiles locally. No profile,
// decryption key or remote permission is created or replaced by this call.
func AppendPresets(ctx context.Context, previous, next Profile) (PresetAppendReceipt, error) {
	return appendPresets(ctx, previous, next, nil)
}

func appendPresets(ctx context.Context, previous, next Profile, fault func(string) error) (PresetAppendReceipt, error) {
	var empty PresetAppendReceipt
	previous.Presets = append([]Preset(nil), previous.Presets...)
	next.Presets = append([]Preset(nil), next.Presets...)
	if _, e := presetIndex(previous); e != nil {
		return empty, e
	}
	if _, e := presetIndex(next); e != nil {
		return empty, e
	}
	n := len(previous.Presets)
	from, to := digest(previous), digest(next)
	if n >= len(next.Presets) || prefixScope(next, n) != from {
		return empty, ErrConflict
	}
	for i, added := range next.Presets[n:] {
		for _, old := range next.Presets[:n+i] {
			if (added.Domain == old.Domain && added.Repository == old.Repository && added.Epoch == old.Epoch) ||
				(added.OwnerFile == old.OwnerFile && added.Domain != old.Domain) {
				return empty, ErrConflict
			}
		}
	}
	x, e := OpenExecutor(ctx, previous, false)
	if errors.Is(e, ErrConflict) {
		// Only the exact latest append can be replayed. A separately
		// initialized output with the same final profile has no receipt.
		x, e = OpenExecutor(ctx, next, false)
	}
	if e != nil {
		return empty, e
	}
	defer x.Close()
	x.Fault = fault
	if e := x.point("recovery-preset-opened"); e != nil {
		return empty, e
	}
	var receipt PresetAppendReceipt
	e = x.admission.state.WithLock(ctx, func() error {
		if e := x.guardProfile(ctx); e != nil {
			// A competing append may have committed between opening the
			// previous profile and acquiring its lock. Keep the same pinned
			// mount. Only a verified ledger for the requested successor
			// can enter the read-only replay branch below.
			if !errors.Is(e, ErrConflict) || x.scope != from {
				return e
			}
			if e := x.guard(ctx); e != nil {
				return e
			}
			x.profile, x.scope = next, to
		}
		ledger, e := x.readLedger()
		if e != nil {
			return e
		}
		if ledger.Scope == to {
			if len(ledger.Changes) == 0 {
				return ErrConflict
			}
			last := ledger.Changes[len(ledger.Changes)-1].Receipt
			if last.PreviousScope != from || last.Scope != to {
				return ErrConflict
			}
			receipt = last
			return x.guardProfile(ctx)
		}
		if ledger.Scope != from {
			return ErrConflict
		}
		state, e := x.admission.load()
		if e != nil {
			return e
		}
		if len(state.Pending) != 0 {
			return ErrConflict
		}
		terminal, e := x.terminalOperations(ctx)
		if e != nil {
			return e
		}
		now := time.Now().Unix()
		if now < 1 || len(ledger.Changes) > 0 && ledger.Changes[len(ledger.Changes)-1].Receipt.AppliedUnix > now {
			return ErrConflict
		}
		receipt = PresetAppendReceipt{Format: PresetAppendFormat, Operation: appendOperation(from, to),
			Node: previous.Node, PreviousScope: from, Scope: to, Added: len(next.Presets) - n,
			Preserved: len(x.history) + len(terminal), AppliedUnix: now}
		ledger.Format, ledger.Scope, ledger.Digest = profileHistoryFormat, to, ""
		ledger.Changes = append(ledger.Changes, presetStep{Receipt: receipt, Terminal: terminal})
		ledger.Digest = digest(ledger)
		data, err := json.Marshal(ledger)
		if err != nil || len(data) > 1<<20 {
			return ErrCapacity
		}
		usage, e := x.admission.measure(ctx)
		if e != nil {
			return e
		}
		reserved := Estimate{Bytes: int64(len(data)) + 65536, Entries: 1}
		if usage.Bytes+reserved.Bytes+admissionHeadroom > x.profile.Limits.Bytes ||
			usage.Entries+reserved.Entries+8 > x.profile.Limits.Entries {
			return ErrCapacity
		}
		if e := x.admission.space(ctx, reserved); e != nil {
			return e
		}
		if e := x.point("recovery-preset-before-commit"); e != nil {
			return e
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := x.guardProfile(ctx); e != nil {
			return e
		}
		if e := x.journal.Write("profile.json", data); e != nil {
			return e
		}
		if e := x.point("recovery-preset-committed"); e != nil {
			return e
		}
		x.profile = next
		x.scope = to
		confirmed, e := x.readLedger()
		if e != nil {
			return e
		}
		if n := len(confirmed.Changes); n == 0 || confirmed.Changes[n-1].Receipt != receipt {
			return ErrConflict
		}
		return x.guardProfile(ctx)
	})
	if e != nil {
		return empty, e
	}
	return receipt, nil
}

// Verify every operation before carrying its original scope across the
// transition. Missing historical records are never treated as unused IDs.
func (x *Executor) terminalOperations(ctx context.Context) (map[string]string, error) {
	dir, e := x.root.Open(".operations")
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	names, e := dir.ReadDir(maxOperations + 8)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(names) >= maxOperations+8 {
		return nil, ErrCapacity
	}
	terminal := map[string]string{}
	retained := 0
	for _, entry := range names {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		name := entry.Name()
		if name == "profile.json" || name == ".lock" || x.journal.IsWriteTemporary(name) {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "operation-"), ".json")
		if !storage.ID(id) || name != "operation-"+id+".json" || !entry.Type().IsRegular() {
			return nil, ErrConflict
		}
		data, e := x.journal.Read(name)
		if e != nil {
			return nil, e
		}
		op, e := x.decodeOperation(data)
		if e != nil {
			return nil, e
		}
		if op.Request.Operation != id || (op.Phase != "COMPLETE" && op.Phase != "STOPPED") {
			return nil, ErrConflict
		}
		if _, known := x.history[id]; known {
			retained++
		} else {
			terminal[id] = op.Digest
		}
	}
	if retained != len(x.history) || retained+len(terminal) > maxOperations {
		return nil, ErrConflict
	}
	return terminal, nil
}
