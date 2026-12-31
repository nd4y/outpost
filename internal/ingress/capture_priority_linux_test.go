package ingress

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func TestAdmittedCaptureBodyPrecedesWaitingReplication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const quantum = 32 << 10
		budget, err := storage.NewHTTPBodyBudget(2 * quantum)
		must(t, err)
		ctx := t.Context()
		start := time.Now()
		session := &Session{intent: Intent{NotBefore: start.Unix() - 1, ExpiresUnix: start.Unix() + 60}, state: sessionState{LastObserved: start.Unix()}}
		// Let a background reader spend one allowance and queue for another.
		background := budget.PaceResponse(ctx, bytes.NewReader(make([]byte, 2*quantum)))
		_, err = io.ReadFull(background, make([]byte, quantum))
		must(t, err)
		done := make(chan time.Time, 1)
		go func() {
			n, e := background.Read(make([]byte, quantum))
			if n != quantum || e != nil {
				t.Error("short background transfer", n, e)
			}
			done <- time.Now()
		}()
		synctest.Wait()
		request := httptest.NewRequestWithContext(ctx, http.MethodPut, "/catalog", bytes.NewReader([]byte("next")))
		defer request.Body.Close()
		got, err := readPacedBody(ctx, httptest.NewRecorder(), request, 1024, budget, session)
		must(t, err)
		// io.ReadAll starts with a 512-byte allowance. A short read carries the
		// rest through EOF, without refunding it to the waiting reader.
		if string(got) != "next" || time.Since(start) != time.Second/2 {
			t.Fatal("capture did not get the next available allowance", time.Since(start))
		}
		if at := <-done; at.Sub(start) <= time.Second/2 || at.Sub(start) > time.Second {
			t.Fatal("background did not resume on the shared budget", at.Sub(start))
		}
	})
}

func TestCaptureReceivePriorityRequiresCurrentSlot(t *testing.T) {
	now := time.Now().Unix()
	newSession := func() *Session {
		return &Session{intent: Intent{NotBefore: now - 1, ExpiresUnix: now + 60}, state: sessionState{LastObserved: now}}
	}
	for _, tc := range []struct {
		name  string
		alter func(*Session)
	}{
		{"inspection", func(s *Session) { s.inspection = true }},
		{"poisoned", func(s *Session) { s.poisoned = true }},
		{"retired", func(s *Session) { s.state.Retired = []byte("retired") }},
		{"reclaimed", func(s *Session) { s.state.Reclaimed = []byte("reclaimed") }},
		{"complete", func(s *Session) { s.state.Complete = true }},
		{"acknowledged", func(s *Session) { s.state.Acknowledged = true }},
		{"rollback", func(s *Session) { s.state.LastObserved = now + 120 }},
		{"before", func(s *Session) { s.intent.NotBefore = now + 120 }},
		{"expired", func(s *Session) { s.intent.ExpiresUnix = now }},
	} {
		s := newSession()
		tc.alter(s)
		if s.activeCapture() {
			t.Fatal("gave priority to inactive slot", tc.name)
		}
	}
	s := newSession()
	s.mu.Lock()
	busy := s.activeCapture()
	s.mu.Unlock()
	if busy || !s.activeCapture() {
		t.Fatal("session contention must fall back without blocking or losing subsequent priority")
	}
}
