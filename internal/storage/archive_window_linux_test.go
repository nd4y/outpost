package storage

import (
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

func TestArchiveMinimumWindowUsesExactDeadline(t *testing.T) {
	policy := ArchivePolicy{Class: "ARCHIVE", Tier: "Bulk", Days: 1, MinimumWindowSeconds: 60,
		MaxParts: 2, MaxBytes: 2, Quote: ArchiveQuote{Currency: "XTS", MaxBatchMicros: 10}}
	first := generation.Object{ID: strings.Repeat("1", 64), Bytes: 1}
	second := generation.Object{ID: strings.Repeat("2", 64), Bytes: 1}
	restored := func(expiry time.Time) string {
		return `ongoing-request="false", expiry-date="` + expiry.UTC().Format(http.TimeFormat) + `"`
	}

	expiry := time.Unix(1_800_000_000, 0)
	reply := archiveReply{bytes: 1, class: policy.Class, state: restored(expiry)}
	for _, tc := range []struct {
		remaining time.Duration
		state     string
	}{
		{time.Minute + time.Nanosecond, "AVAILABLE"},
		{time.Minute, "AVAILABLE"},
		{time.Minute - time.Nanosecond, "EXPIRING"},
		{59100 * time.Millisecond, "EXPIRING"},
		{time.Nanosecond, "EXPIRING"},
		{0, "EXPIRED"},
		{-time.Nanosecond, "EXPIRED"},
	} {
		part, err := reply.observation(first, policy, expiry.Add(-tc.remaining))
		if err != nil || part.State != tc.state || part.ExpiresUnix != expiry.Unix() {
			t.Errorf("%s remaining: got %+v, %v, want %s", tc.remaining, part, err, tc.state)
		}
	}

	// The first HEAD is just in time. Reading online metadata consumes part
	// of the same second. The batch must no longer authorize recovery.
	synctest.Test(t, func(t *testing.T) {
		b, err := New(Profile{Kind: "s3", Namespace: Hash([]byte("window")), Endpoint: "https://archive.invalid/parts",
			Region: "fixture", MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1,
			TimeoutMillis: 2000, CredentialScope: "namespace", NoDelete: true},
			Credentials{Access: "test", Secret: "fixture", ExpiresUnix: time.Now().Add(time.Hour).Unix()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		calls := 0
		deadline := time.Now().Add(time.Minute)
		b.client.Transport = meterRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != http.MethodHead || calls > 2 {
				t.Fatalf("unexpected archive request %d %s", calls, r.Method)
			}
			header := make(http.Header)
			if calls == 1 {
				header.Set("X-Amz-Storage-Class", policy.Class)
				header.Set("X-Amz-Restore", restored(deadline))
			} else {
				time.Sleep(500 * time.Millisecond)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: header, Body: http.NoBody, ContentLength: 1, Request: r}, nil
		})
		result, err := b.RetrieveArchive(t.Context(), policy, []generation.Object{first, second}, map[string]bool{second.ID: true}, 2)
		if err != nil || calls != 2 || result.Ready || result.NeedsRequest != 0 || result.RequestsAcknowledged != 0 ||
			result.EarliestExpiryUnix != deadline.Unix() || len(result.Parts) != 2 ||
			result.Parts[0].State != "AVAILABLE" || result.Parts[1].State != "ONLINE" {
			t.Fatalf("window changed during metadata check: %+v, calls=%d, err=%v", result, calls, err)
		}
	})
}
