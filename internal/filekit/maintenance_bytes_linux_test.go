package filekit

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
)

func maintenanceInventory(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	objects, err := s.objectInventory()
	if err != nil {
		t.Fatal(err)
	}
	return objects
}

func maintenanceFields(t *testing.T, result MaintenanceStats) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func checkMaintenanceBytes(t *testing.T, result MaintenanceStats, before, after map[string]int64) {
	t.Helper()
	// Repack can add new objects in the same operation. Compare by ID,
	// since the net change in store size would hide replacements.
	var removed, retained int64
	for id, size := range before {
		if _, ok := after[id]; !ok {
			removed += size
		}
	}
	for _, size := range after {
		retained += size
	}
	fields := maintenanceFields(t, result)
	if string(fields["garbageObjectBytesRemoved"]) != strconv.FormatInt(removed, 10) ||
		string(fields["retainedObjectBytes"]) != strconv.FormatInt(retained, 10) {
		t.Fatalf("removed and retained bytes = %s, %s, want %d, %d",
			fields["garbageObjectBytesRemoved"], fields["retainedObjectBytes"], removed, retained)
	}
}

func TestMaintenanceMeasuresUniqueObjectBytes(t *testing.T) {
	base, s, source, data := fixture(t, MaxChunk+1)
	ctx := t.Context()
	first := mustBackup(t, s, source, BackupOptions{Names: []string{"original"}})
	// A rename shares every payload block but has its own descriptor.
	second := mustBackup(t, s, source, BackupOptions{
		File: first.File, Previous: first.Version, Names: []string{"renamed"},
	})
	if first.Version == second.Version || second.NewPayloadBytes != 0 {
		t.Fatal("expected two versions sharing their payload")
	}
	saved := filepath.Join(base, "export")
	if err := s.Export(ctx, first.Version, saved); err != nil {
		t.Fatal(err)
	}
	before := maintenanceInventory(t, s)
	repacked, err := s.Repack(ctx)
	if err != nil || repacked.PayloadObjectsReplaced == 0 {
		t.Fatal("expected changed packs", err)
	}
	packed := maintenanceInventory(t, s)
	checkMaintenanceBytes(t, repacked, before, packed)

	retired, err := s.Retire(ctx, []string{first.Version})
	if err != nil || retired.GarbageObjectsRemoved == 0 {
		t.Fatal("expected collection of the retired descriptor", err)
	}
	remaining := maintenanceInventory(t, s)
	checkMaintenanceBytes(t, retired, packed, remaining)
	mustRestore(t, s, second.Version, filepath.Join(base, "retained"), data, false)

	last, err := s.Retire(ctx, []string{second.Version})
	if err != nil {
		t.Fatal(err)
	}
	empty := maintenanceInventory(t, s)
	if len(empty) != 0 {
		t.Fatal("objects remain after the last reference was retired")
	}
	checkMaintenanceBytes(t, last, remaining, empty)
	reader := s.Owner
	reader.SigningKey = nil
	kit, err := OpenStore(saved, reader, false)
	if err != nil {
		t.Fatal(err)
	}
	defer kit.Close()
	mustRestore(t, kit, first.Version, filepath.Join(base, "independent"), data, true)
}

func TestMaintenanceBytesRequireDurableGC(t *testing.T) {
	for _, point := range []string{"gc-object-removed", "gc-durable"} {
		t.Run(point, func(t *testing.T) {
			base, s, source, data := fixture(t, 2048)
			ctx := t.Context()
			v := mustBackup(t, s, source, BackupOptions{Names: []string{"file"}})
			failure := errors.New("injected GC failure")
			s.Fault = func(name string) error {
				if name == point {
					return failure
				}
				return nil
			}
			// A single unchanged pack leaves only the previous descriptor
			// to collect. A failed operation still reports the removal count.
			result, err := s.Repack(ctx)
			s.Fault = nil
			if !errors.Is(err, failure) || result.GarbageObjectsRemoved != 1 {
				t.Fatal("lost the original error or partial removal count", err, result.GarbageObjectsRemoved)
			}
			fields := maintenanceFields(t, result)
			if fields["garbageObjectBytesRemoved"] != nil || fields["retainedObjectBytes"] != nil {
				t.Fatal("failed GC published unconfirmed byte counts")
			}
			before := maintenanceInventory(t, s)
			retry, err := s.Retire(ctx, nil)
			if err != nil || retry.GarbageObjectsRemoved != 0 {
				t.Fatal("retry counted a previous removal", err)
			}
			checkMaintenanceBytes(t, retry, before, maintenanceInventory(t, s))
			mustRestore(t, s, v.Version, filepath.Join(base, "recovered"), data, false)
		})
	}
}
