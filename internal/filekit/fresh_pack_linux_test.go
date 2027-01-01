package filekit

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

type freshPackSink struct {
	*objectSink
	payloadBytes atomic.Int64
}

func (s *freshPackSink) ParallelWrites() int { return 2 }

func (s *freshPackSink) WriteFreshPack(ctx context.Context, ref Object, b []byte) (bool, error) {
	created, err := s.objectSink.Write(ctx, ref, b)
	if err == nil {
		s.payloadBytes.Add(int64(len(b)))
	}
	return created, err
}

func TestFreshPackDispatchExcludesMetadataAndReusedCiphertext(t *testing.T) {
	base, local, source, original := fixture(t, 12<<20)
	ctx := t.Context()
	sink := &freshPackSink{objectSink: &objectSink{objects: map[string][]byte{}}}
	cache := filepath.Join(base, "new-packs")
	s, err := OpenStreamingStore(cache, local.Owner, true, sink)
	entryOK(t, err)
	defer s.Close()
	take := func(prior Stats) Stats {
		t.Helper()
		before := sink.payloadBytes.Load()
		stats, e := s.Backup(ctx, source, BackupOptions{File: prior.File, Previous: prior.Version, Names: []string{"payload"}})
		entryOK(t, e)
		if sent := sink.payloadBytes.Load() - before; sent != stats.NewPayloadBytes {
			t.Fatalf("fresh pack path sent %d bytes for %d bytes of new payload", sent, stats.NewPayloadBytes)
		}
		return stats
	}
	first := take(Stats{})
	checks := sink.checks
	same := take(first)
	if first.NewPayloadBytes <= 0 || same.NewPayloadBytes != 0 || sink.checks <= checks {
		t.Fatal("stable data was not checked through the retained object path")
	}
	changed := append([]byte(nil), original...)
	changed[6<<20] ^= 1
	entryOK(t, os.WriteFile(source, changed, 0640))
	next := take(same)
	if next.NewPayloadBytes <= 0 || next.NewPayloadBytes >= first.NewPayloadBytes {
		t.Fatal("increment resent unrelated ciphertext")
	}
	mustRestore(t, s, first.Version, filepath.Join(base, "before"), original, false)
	mustRestore(t, s, next.Version, filepath.Join(base, "after"), changed, false)
}
