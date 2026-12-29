package upload

import (
	"fmt"
	"math"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"golang.org/x/sys/unix"
)

// Slots count complete plaintext outputs retained at once. In both modes
// seven separate offline consumers still have to verify seven restores.
func externalScaleSlots(value string) (uint64, error) {
	switch value {
	case "", "7":
		return 7, nil
	case "1":
		return 1, nil
	default:
		return 0, fmt.Errorf("expected one serial recovery slot or seven retained outputs")
	}
}

type externalScaleSpace struct {
	Available, Reserve, Needed, Inodes uint64
}

// A history is one unique union of three signed catalogs and their object
// dependencies. A holder, an HTTPS target and a downloaded replica each
// allocate a history independently. Statfs already excludes completed work.
// This is an admission estimate, not a reservation against unrelated writers.
func externalScaleBudget(sourceBytes, closureBytes, entries, histories, slots uint64, fs unix.Statfs_t) (externalScaleSpace, error) {
	var s externalScaleSpace
	if (sourceBytes != 128<<20 && sourceBytes != 100<<30) || (slots != 1 && slots != 7) || histories > 7 {
		return s, fmt.Errorf("unexpected external scale profile")
	}
	// Bound products before multiplication. Each of three catalogs has
	// at most MaxObjects dependencies. Count catalog and object bytes once.
	const maxEntry = max(generation.MaxCatalog, generation.MaxObject)
	if entries < 4 || entries > 3*(generation.MaxObjects+1) || closureBytes < entries || closureBytes > entries*maxEntry {
		return s, fmt.Errorf("invalid external scale dependency footprint")
	}
	if fs.Bsize <= 0 || fs.Bsize > 64<<10 || fs.Blocks == 0 || fs.Bavail > fs.Bfree || fs.Bfree > fs.Blocks || fs.Blocks > math.MaxUint64/uint64(fs.Bsize) || fs.Files == 0 || fs.Ffree > fs.Files {
		return s, fmt.Errorf("unusable external scale filesystem counters")
	}
	volume := fs.Blocks * uint64(fs.Bsize)
	s.Available = fs.Bavail * uint64(fs.Bsize)
	s.Reserve = volume / 5
	if volume%5 != 0 {
		s.Reserve++
	}
	// Allow for block rounding, object directories, markers and indexes.
	// Keep a separate fixed margin for plans, helper journals, caches, logs,
	// metadata and in-flight writes, including the final consumer handoff.
	historyBytes := max(sourceBytes, closureBytes) + entries*(64<<10)
	s.Needed = histories*historyBytes + slots*sourceBytes + (4 << 30)
	s.Inodes = histories*entries*4 + 32768
	if s.Available < s.Reserve || s.Available-s.Reserve < s.Needed || fs.Ffree < s.Inodes {
		return s, fmt.Errorf("insufficient external scale space or inodes above reserve")
	}
	return s, nil
}

func TestExternalScaleRecoverySlots(t *testing.T) {
	for arg, want := range map[string]uint64{"": 7, "1": 1, "7": 7} {
		if slots, err := externalScaleSlots(arg); err != nil || slots != want {
			t.Fatalf("recovery slots %q = %d, %v", arg, slots, err)
		}
	}
	for _, arg := range []string{"0", "-1", "2", "6", "8", "01", " 1", "1 ", "serial"} {
		if _, err := externalScaleSlots(arg); err == nil {
			t.Fatalf("unadmitted recovery slots %q", arg)
		}
	}
}
