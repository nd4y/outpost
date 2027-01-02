package capture

import (
	"encoding/json"
	"math"
	"testing"
)

func TestNativeBtrfsCapacityLegacyProfile(t *testing.T) {
	p := BtrfsProducerProfile{Format: BtrfsProducerFormat, MaxRetained: 2, MinFreeBytes: 10}
	for _, tc := range []struct {
		count int
		free  uint64
		want  string
	}{
		{1, 10, "ADMISSIBLE"},
		{1, 9, "FREE_RESERVE"},
		{2, 9, "RETAINED_LIMIT"},
		{3, 10, "RETAINED_LIMIT"},
	} {
		got, err := assessBtrfsCapacity(p, tc.count, tc.free, 0, nil)
		must(t, err)
		if got.State != tc.want || got.BudgetMeasured || got.GrowthReserveBytes != 0 {
			t.Fatalf("legacy count=%d free=%d: state=%s measured=%t growth=%d", tc.count, tc.free, got.State, got.BudgetMeasured, got.GrowthReserveBytes)
		}
	}
	// A zero budget must preserve the prior wire shape. Check a nonzero
	// profile as well so a missing or misnamed field cannot pass silently.
	for _, limit := range []uint64{0, 90} {
		p.MaxSnapshotReferencedBytes = limit
		raw, err := json.Marshal(p)
		must(t, err)
		var fields map[string]json.RawMessage
		must(t, json.Unmarshal(raw, &fields))
		value, ok := fields["maxSnapshotReferencedBytes"]
		if ok != (limit != 0) || ok && string(value) != "90" {
			t.Fatalf("unexpected snapshot budget field for limit %d", limit)
		}
	}
}

func TestNativeBtrfsCapacityMeasuredThresholds(t *testing.T) {
	retained := []nativeQuotaUsage{{referenced: 40, exclusive: 12}, {referenced: 30, exclusive: 30}}
	// References include exclusive extents. Only the remaining shared
	// extents can add to the source growth reserve.
	for _, tc := range []struct {
		maxRetained int
		limit, free uint64
		want        string
	}{
		{3, 90, 60, "ADMISSIBLE"},
		{3, 90, 59, "FREE_RESERVE"},
		{3, 89, 60, "SNAPSHOT_LIMIT"},
		{3, 89, 59, "SNAPSHOT_LIMIT"},
		{2, 89, 59, "RETAINED_LIMIT"},
		{1, 90, 60, "RETAINED_LIMIT"},
	} {
		p := BtrfsProducerProfile{MaxRetained: tc.maxRetained, MinFreeBytes: 12, MaxSnapshotReferencedBytes: tc.limit}
		got, err := assessBtrfsCapacity(p, len(retained), tc.free, 20, retained)
		must(t, err)
		if got.State != tc.want || !got.BudgetMeasured || got.ReferencedBytes != 70 || got.ExclusiveBytes != 42 || got.GrowthReserveBytes != 48 {
			t.Fatalf("count limit=%d byte limit=%d free=%d: want %s, got %+v", tc.maxRetained, tc.limit, tc.free, tc.want, got)
		}
	}
	p := BtrfsProducerProfile{MaxRetained: 1, MinFreeBytes: 12, MaxSnapshotReferencedBytes: 20}
	got, err := assessBtrfsCapacity(p, 0, 32, 20, nil)
	must(t, err)
	if got.State != "ADMISSIBLE" || !got.BudgetMeasured || got.ReferencedBytes != 0 || got.ExclusiveBytes != 0 || got.GrowthReserveBytes != 20 {
		t.Fatalf("first snapshot must reserve the source limit: %+v", got)
	}
}

func TestNativeBtrfsCapacityRejectsInvalidUsage(t *testing.T) {
	p := BtrfsProducerProfile{MaxRetained: 3, MaxSnapshotReferencedBytes: 100}
	valid := nativeQuotaUsage{referenced: 10, exclusive: 0}
	for _, tc := range []struct {
		count    int
		source   uint64
		retained []nativeQuotaUsage
	}{
		{0, 0, nil},
		{1, 0, []nativeQuotaUsage{valid}},
		{1, 10, nil},
		{2, 10, []nativeQuotaUsage{valid}},
		{1, 10, []nativeQuotaUsage{valid, valid}},
		{2, 10, []nativeQuotaUsage{valid, {}}},
		{1, 10, []nativeQuotaUsage{{referenced: 10, exclusive: 11}}},
	} {
		if _, err := assessBtrfsCapacity(p, tc.count, 100, tc.source, tc.retained); err == nil {
			t.Fatalf("accepted invalid quota evidence: %+v", tc)
		}
	}
}

func TestNativeBtrfsCapacityOverflowFailsClosed(t *testing.T) {
	const max uint64 = math.MaxUint64
	p := BtrfsProducerProfile{MaxRetained: 16, MaxSnapshotReferencedBytes: max, MinFreeBytes: max - 2}
	// Both sums reach the exact maximum without overflowing.
	got, err := assessBtrfsCapacity(p, 1, max, 1, []nativeQuotaUsage{{referenced: max - 1, exclusive: max - 2}})
	must(t, err)
	if got.State != "ADMISSIBLE" || got.GrowthReserveBytes != 2 || !got.BudgetMeasured {
		t.Fatalf("exact maximum refused: %+v", got)
	}
	for _, tc := range []struct {
		name     string
		floor    uint64
		retained []nativeQuotaUsage
	}{
		{"sum of references", 0, []nativeQuotaUsage{{referenced: max, exclusive: max}, {referenced: 1}}},
		{"sum of exclusive bytes", 0, []nativeQuotaUsage{{referenced: max, exclusive: max}, {referenced: 1, exclusive: 1}}},
		{"references plus source", 0, []nativeQuotaUsage{{referenced: max, exclusive: max}}},
		{"shared bytes plus source", 0, []nativeQuotaUsage{{referenced: max}}},
		{"free floor plus growth", max, nil},
	} {
		p.MinFreeBytes = tc.floor
		got, err := assessBtrfsCapacity(p, len(tc.retained), max, 1, tc.retained)
		if err == nil && got.State == "ADMISSIBLE" {
			t.Fatalf("overflow admitted: %s", tc.name)
		}
	}
}
