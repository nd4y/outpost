package storage

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestCredentialExpiryDoesNotMaskHTTPDenial(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte(t.Name())), Before: func(w http.ResponseWriter, _ *http.Request, _, _ string, _ []byte) bool {
				w.WriteHeader(status)
				return true
			}})
			b := backend(t, s)
			_, err := b.Get(context.Background(), "denied")
			if !errors.Is(err, ErrDenied) || errors.Is(err, ErrCredentialsExpired) {
				t.Fatal("server denial misclassified", err)
			}
			b.credentials.ExpiresUnix = time.Now().Unix() - 1
			_, err = b.Get(context.Background(), "local")
			if !errors.Is(err, ErrCredentialsExpired) || !errors.Is(err, ErrDenied) || s.Snapshot().Requests != 1 {
				t.Fatal("local expiry must fail before transport", err)
			}
		})
	}
}

func TestCredentialRotationKeepsServerThrottle(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(t.Name())), Before: func(w http.ResponseWriter, _ *http.Request, _, _ string, _ []byte) bool {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				return true
			}})
			old := backend(t, s)
			old.credentials.ExpiresUnix = time.Now().Add(10 * time.Second).Unix()
			until := time.Now().Add(2 * time.Minute)
			ctx := WithRetryHorizon(context.Background(), until)
			before := time.Now()
			if _, err := old.Get(ctx, "throttle"); !errors.Is(err, ErrUnavailable) {
				t.Fatal(err)
			}
			next := old.NextRequest()
			if next.Before(before.Add(60*time.Second)) || next.After(until) {
				t.Fatal("server cooldown lost at local credential boundary", next)
			}
			fresh := backend(t, s)
			rotated, err := fresh.ContinueAdmission(old)
			if err != nil {
				t.Fatal(err)
			}
			if rotated.NextRequest() != next || rotated.gate != old.gate || rotated.client != fresh.client ||
				!rotated.CredentialExpiry().After(old.CredentialExpiry()) {
				t.Fatal("transport, expiry or target budget changed incorrectly")
			}
			limited, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			if _, err = rotated.Get(limited, "paced"); !errors.Is(err, context.DeadlineExceeded) || s.Snapshot().Requests != 1 {
				t.Fatal("rotation bypassed server cooldown", err)
			}
		})
	}
}

func TestCredentialRotationCannotChangeSharedBudgets(t *testing.T) {
	s := teststore.New(t, teststore.Options{Kind: "webdav", Namespace: Hash([]byte(t.Name()))})
	old, fresh := backend(t, s), backend(t, s)
	gate, err := NewRequestGate(old.Profile())
	if err != nil {
		t.Fatal(err)
	}
	account, err := NewAccountRequestGate(1, 5)
	if err != nil {
		t.Fatal(err)
	}
	link, err := NewHTTPBodyBudget(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(b *Backend) *Backend {
		b, err := b.WithRequestGate(gate)
		if err != nil {
			t.Fatal(err)
		}
		b, err = b.WithAccountRequestGate(account)
		if err != nil {
			t.Fatal(err)
		}
		b, err = b.WithHTTPBodyBudget(link)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	old, fresh = bind(old), bind(fresh)
	if _, err := fresh.ContinueAdmission(old); err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*Backend){
		func(b *Backend) { b.profile.Namespace = Hash([]byte("other")) },
		func(b *Backend) { b.gate, _ = NewRequestGate(b.Profile()) },
		func(b *Backend) { b.account = nil },
		func(b *Backend) { b.bodyBudget = nil },
	} {
		different := *fresh
		alter(&different)
		if _, err := different.ContinueAdmission(old); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted different scope or pacing", err)
		}
	}
}

func TestConditionalProbePreservesSecondPutFailure(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		for _, tc := range []struct {
			status int
			want   error
		}{
			{http.StatusUnauthorized, ErrDenied},
			{http.StatusForbidden, ErrDenied},
			{http.StatusTooManyRequests, ErrUnavailable},
			{http.StatusInsufficientStorage, ErrCapacity},
		} {
			t.Run(kind+"/"+http.StatusText(tc.status), func(t *testing.T) {
				var puts atomic.Int32
				s := teststore.New(t, teststore.Options{Kind: kind, Namespace: Hash([]byte(t.Name())), Before: func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
					if r.Method == http.MethodPut && strings.HasPrefix(key, "probe-") && puts.Add(1) == 2 {
						w.WriteHeader(tc.status)
						return true
					}
					return false
				}})
				b := backend(t, s)
				b.profile.Attempts = 1
				if err := b.Probe(t.Context()); !errors.Is(err, tc.want) || errors.Is(err, ErrCredentialsExpired) || puts.Load() != 2 {
					t.Fatal("second conditional write lost its failure", err, puts.Load())
				}
			})
		}
	}
}
