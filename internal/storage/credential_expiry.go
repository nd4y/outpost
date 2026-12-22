package storage

import (
	"context"
	"fmt"
	"time"
)

// ErrCredentialsExpired distinguishes a local deadline from a server denial.
// Callers without a credential resolver continue to treat it as access denied.
var ErrCredentialsExpired = fmt.Errorf("%w: local credentials expired", ErrDenied)

// CredentialExpiry exposes no credential material.
func (b *Backend) CredentialExpiry() time.Time {
	return time.Unix(b.credentials.ExpiresUnix, 0)
}

// ContinueAdmission transfers the freshly resolved transport to a client with
// the old target's concurrency, pacing and throttle history. A resolver cannot
// change a shared rate or byte budget during the lifetime of the queue.
func (b *Backend) ContinueAdmission(previous *Backend) (*Backend, error) {
	if b == nil || previous == nil || b.profile != previous.profile ||
		b.account != previous.account || b.bodyBudget != previous.bodyBudget ||
		b.sharedGate != previous.sharedGate || (b.sharedGate && b.gate != previous.gate) {
		return nil, ErrDenied
	}
	bound := *b
	bound.gate = previous.gate
	return &bound, nil
}

type retryHorizonKey struct{}

// WithRetryHorizon lets an upload queue preserve Retry-After across a key
// rotation up to its signed plan expiry. It never extends a request deadline.
func WithRetryHorizon(ctx context.Context, expiry time.Time) context.Context {
	return context.WithValue(ctx, retryHorizonKey{}, expiry)
}

func (b *Backend) retryWindow(ctx context.Context) time.Duration {
	until := b.CredentialExpiry()
	if plan, ok := ctx.Value(retryHorizonKey{}).(time.Time); ok && plan.After(until) {
		until = plan
	}
	return max(time.Duration(0), time.Until(until))
}
