package sourceagent

import (
	"fmt"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

type ingressBlockCounts struct {
	Blocks         int64 `json:"blocks"`
	Bytes          int64 `json:"bytes"`
	AddedBlocks    int64 `json:"addedBlocks"`
	AddedBytes     int64 `json:"addedBytes"`
	RemovedBlocks  int64 `json:"removedBlocks"`
	RemovedBytes   int64 `json:"removedBytes"`
	ReusedBlocks   int64 `json:"reusedBlocks"`
	ReusedBytes    int64 `json:"reusedBytes"`
	RepackedBlocks int64 `json:"repackedBlocks"`
	RepackedBytes  int64 `json:"repackedBytes"`
}

// ingressBlockDelta compares occurrences in two verified descriptors. Byte
// counts are logical content sizes, independent of file position and wire cost.
func ingressBlockDelta(before, after []filekit.Block) ingressBlockCounts {
	type content struct {
		hash  string
		bytes int
	}
	exact := make(map[filekit.Block]int64, len(before))
	for _, block := range before {
		exact[block]++
	}
	// A repacked occurrence must not consume a later exact match.
	pending := make(map[content]int64)
	result := ingressBlockCounts{Blocks: int64(len(after))}
	for _, block := range after {
		result.Bytes += int64(block.Bytes)
		if exact[block] > 0 {
			exact[block]--
			result.ReusedBlocks++
			result.ReusedBytes += int64(block.Bytes)
		} else if len(before) > 0 {
			pending[content{block.Hash, block.Bytes}]++
		}
	}
	for block, count := range exact {
		if count == 0 {
			continue
		}
		key := content{block.Hash, block.Bytes}
		repacked := min(count, pending[key])
		if repacked > 0 {
			pending[key] -= repacked
			result.RepackedBlocks += repacked
			result.RepackedBytes += repacked * int64(block.Bytes)
		}
		result.RemovedBlocks += count - repacked
		result.RemovedBytes += (count - repacked) * int64(block.Bytes)
	}
	result.AddedBlocks = result.Blocks - result.ReusedBlocks - result.RepackedBlocks
	result.AddedBytes = result.Bytes - result.ReusedBytes - result.RepackedBytes
	return result
}

func TestIngressBlockDelta(t *testing.T) {
	block := func(hash, size, object, offset int) filekit.Block {
		return filekit.Block{
			Hash: fmt.Sprintf("%064x", hash), Bytes: size,
			Object: filekit.Object{ID: fmt.Sprintf("%064x", object), Bytes: 4096},
			Offset: offset, CipherBytes: size + 28,
		}
	}
	a, b, c := block(1, 11, 101, 0), block(1, 11, 102, 0), block(1, 11, 103, 0)
	shifted, removed, added := block(2, 17, 104, 0), block(3, 23, 105, 0), block(4, 31, 106, 0)
	first, second := block(5, 13, 107, 0), block(5, 13, 107, 41)
	before := []filekit.Block{a, a, b, shifted, removed, first}
	after := []filekit.Block{added, c, shifted, a, a, second, c}
	check := func(old, next []filekit.Block, want ingressBlockCounts) {
		t.Helper()
		if got := ingressBlockDelta(old, next); got != want {
			t.Fatalf("unexpected block counts: got %+v, want %+v", got, want)
		}
	}
	check(nil, before, ingressBlockCounts{Blocks: 6, Bytes: 86, AddedBlocks: 6, AddedBytes: 86})
	check(before, before, ingressBlockCounts{Blocks: 6, Bytes: 86, ReusedBlocks: 6, ReusedBytes: 86})
	check([]filekit.Block{a}, []filekit.Block{b, a}, ingressBlockCounts{
		Blocks: 2, Bytes: 22, ReusedBlocks: 1, ReusedBytes: 11, AddedBlocks: 1, AddedBytes: 11,
	})
	check(before, after, ingressBlockCounts{
		Blocks: 7, Bytes: 105, AddedBlocks: 2, AddedBytes: 42, RemovedBlocks: 1, RemovedBytes: 23,
		ReusedBlocks: 3, ReusedBytes: 39, RepackedBlocks: 2, RepackedBytes: 24,
	})
	check(after, before, ingressBlockCounts{
		Blocks: 6, Bytes: 86, AddedBlocks: 1, AddedBytes: 23, RemovedBlocks: 2, RemovedBytes: 42,
		ReusedBlocks: 3, ReusedBytes: 39, RepackedBlocks: 2, RepackedBytes: 24,
	})
	check(before, nil, ingressBlockCounts{RemovedBlocks: 6, RemovedBytes: 86})
}
