package upload

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// The queue owns one slot per target profile. Only resolution is serialized:
// transfers on a live backend still share its admission limits concurrently.
type backendSlot struct {
	resolving chan struct{}
	current   *storage.Backend
}

func newBackendSlot() *backendSlot {
	return &backendSlot{resolving: make(chan struct{}, 1)}
}

func (s *backendSlot) get(ctx context.Context, profile storage.Profile, resolve BackendResolver, now func() time.Time) (*storage.Backend, error) {
	select {
	case s.resolving <- struct{}{}:
		defer func() { <-s.resolving }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	previous := s.current
	if previous != nil {
		if previous.Profile() != profile {
			return nil, ErrDenied
		}
		if now().Before(previous.CredentialExpiry()) {
			return previous, nil
		}
	}
	fresh, err := resolve(ctx, profile)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && (fresh == nil || fresh.Profile() != profile) {
		err = ErrDenied
	}
	if err == nil && !now().Before(fresh.CredentialExpiry()) {
		err = storage.ErrCredentialsExpired
	}
	candidate := fresh
	if err == nil && previous != nil {
		candidate, err = fresh.ContinueAdmission(previous)
	}
	if err != nil {
		if fresh != nil && fresh != previous {
			fresh.Close()
		}
		return nil, err
	}
	s.current = candidate
	if previous != nil {
		// CloseIdleConnections does not interrupt an in-flight request.
		previous.Close()
	}
	return candidate, nil
}

// The queue joins all attempts before closing the slots.
func (s *backendSlot) close() {
	if s.current != nil {
		s.current.Close()
	}
}
