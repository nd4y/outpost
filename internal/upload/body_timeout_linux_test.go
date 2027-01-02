package upload

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestExternalPublicationReadbackTimeoutResumesBothProtocols(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := fixtureBytes(t, 150<<10)
			changed := bytes.Clone(f.data)
			changed[0] ^= 1
			must(t, os.WriteFile(f.input, changed, 0640))
			next, version := f.capture(t, 2, f.id)
			trust := f.authority.Generation
			marker := "complete-" + next

			// The profile's request timeout must expire before this outer guard.
			// Canceling the guard also releases the handler on any test failure.
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			var armed atomic.Bool
			var reads, rewrites, markers atomic.Int32
			var key string
			var body []byte
			flushed, canceled := make(chan struct{}), make(chan struct{})
			target := f.server(t, kind, 0, func(w http.ResponseWriter, r *http.Request, _, name string, _ []byte) bool {
				if r.Method == http.MethodPut && name == marker {
					markers.Add(1)
				}
				if !armed.Load() || name != key {
					return false
				}
				if r.Method == http.MethodPut {
					rewrites.Add(1)
				}
				if r.Method != http.MethodGet || reads.Add(1) != 1 {
					return false
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.WriteHeader(http.StatusOK)
				if _, err := w.Write(body[:1]); err != nil || http.NewResponseController(w).Flush() != nil {
					return true
				}
				close(flushed)
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-ctx.Done():
				}
				return true
			})
			b := f.backend(t, target, 0)
			must(t, b.Probe(ctx))

			// Publish re-reads the sealed dependencies in ID order. Stall in
			// the second part of the new payload, after a whole part has passed.
			var expectedRead int64
			stage := func(id string) []byte {
				t.Helper()
				raw, err := f.replicas[0].Catalog(ctx, id)
				must(t, err)
				refs, err := generation.Dependencies(raw, trust)
				must(t, err)
				for _, ref := range refs {
					data, err := f.replicas[0].ReadObject(ctx, id, ref)
					must(t, err)
					must(t, b.PutBlob(ctx, ref, data))
					if id != next || key != "" {
						continue
					}
					blob, err := b.Descriptor(ctx, ref)
					must(t, err)
					if len(blob.Parts) < 3 {
						expectedRead += int64(ref.Bytes)
						continue
					}
					key = "part-" + blob.Parts[1].ID
					body, err = b.ReadPart(ctx, blob.Parts[1])
					must(t, err)
					expectedRead += int64(blob.Parts[0].Bytes) + 1
				}
				return raw
			}
			must(t, b.Publish(ctx, stage(f.id), trust))
			raw := stage(next)
			if len(body) < 2 || target.Snapshot().Writes[key] != 1 || b.Profile().Concurrency != 1 {
				t.Fatal("expected a stored multipart payload and a single request slot")
			}

			armed.Store(true)
			attempt, meter := storage.WithHTTPMeter(ctx, b.Profile())
			err := b.Publish(attempt, raw, trust)
			if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				t.Fatal("expected a request timeout with the publication context still live", err)
			}
			select {
			case <-flushed:
			default:
				t.Fatal("timeout occurred before the response prefix was flushed")
			}
			select {
			case <-canceled:
			case <-ctx.Done():
				t.Fatal("server did not observe cancellation of the stalled read")
			}
			counts := meter.Snapshot()
			if !counts.Valid() || counts.Incomplete || counts.ObjectResponseBytes != expectedRead || counts.PutRequests != 0 ||
				reads.Load() != 1 || markers.Load() != 0 {
				t.Fatal("unexpected partial read or premature publication", counts)
			}
			if _, err := b.Catalog(ctx, next, trust); !errors.Is(err, storage.ErrNotFound) {
				t.Fatal("timed-out generation was visible", err)
			}
			recoverBytes(t, f, target, f.id, f.version, f.data)

			// The same single-slot client must be able to read the whole part
			// again and publish without replacing the immutable object.
			must(t, b.Publish(ctx, raw, trust))
			if reads.Load() != 2 || markers.Load() != 1 || rewrites.Load() != 0 || target.Snapshot().Writes[key] != 1 {
				t.Fatal("retry skipped readback, rewrote the part or duplicated publication")
			}
			recoverBytes(t, f, target, f.id, f.version, f.data)
			recoverBytes(t, f, target, next, version, changed)
		})
	}
}
