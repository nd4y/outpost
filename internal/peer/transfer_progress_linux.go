package peer

import (
	"sync"

	"github.com/nd4y/outpost/internal/generation"
)

// transferProgress fixes the denominator before any parallel requests. Push
// has already checked the peer's unordered list for membership and uniqueness.
// For Pull, Dependencies and MissingMetadata both enumerate unique objects in
// ID order. Match the local subset against the authenticated catalog in memory.
func (c *Client) transferProgress(refs, missing []generation.Object, push bool) func(int) {
	observe := c.ObserveTransferProgress
	if observe == nil || c.repair != "" || len(missing) == 0 {
		return nil
	}
	var planned int64
	next := 0
	for _, ref := range missing {
		if !push {
			for next < len(refs) && refs[next].ID < ref.ID {
				next++
			}
			if next == len(refs) || refs[next] != ref {
				return nil
			}
			next++
		}
		// The catalog bounds this sum by MaxObjects * MaxObject.
		planned += int64(ref.Bytes)
	}
	observe(0, planned)

	// Each parallel task confirms once, after any retries. A concurrent
	// writer may have supplied the object since the initial missing list.
	// Hold the lock through delivery so callbacks cannot overtake each other.
	var mu sync.Mutex
	var confirmed int64
	return func(n int) {
		mu.Lock()
		defer mu.Unlock()
		confirmed += int64(n)
		observe(confirmed, planned)
	}
}
