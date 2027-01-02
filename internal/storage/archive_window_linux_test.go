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

	// Each payload HEAD is in time, but the earliest deadline no longer
	// covers a full minute after the final online metadata HEAD.
	checkWindow := func(t *testing.T, windows []time.Duration, earliest, delay time.Duration) {
		t.Helper()
		objects := []generation.Object{first, second, {ID: strings.Repeat("3", 64), Bytes: 1}}
		parts := objects[:len(windows)+1]
		limits := policy
		limits.MaxParts, limits.MaxBytes = len(parts), int64(len(parts))
		b, err := New(Profile{Kind: "s3", Namespace: Hash([]byte("window")), Endpoint: "https://archive.invalid/parts",
			Region: "fixture", MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1,
			TimeoutMillis: 2000, CredentialScope: "namespace", NoDelete: true},
			Credentials{Access: "test", Secret: "fixture", ExpiresUnix: time.Now().Add(time.Hour).Unix()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		calls := 0
		start := time.Now()
		b.client.Transport = meterRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != http.MethodHead || calls > len(parts) {
				t.Fatalf("unexpected archive request %d %s", calls, r.Method)
			}
			header := make(http.Header)
			if calls <= len(windows) {
				header.Set("X-Amz-Storage-Class", policy.Class)
				header.Set("X-Amz-Restore", restored(start.Add(windows[calls-1])))
			} else {
				time.Sleep(delay)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: header, Body: http.NoBody, ContentLength: 1, Request: r}, nil
		})
		hot := map[string]bool{parts[len(windows)].ID: true}
		result, err := b.RetrieveArchive(t.Context(), limits, parts, hot, len(parts))
		if err != nil || calls != len(parts) || result.Ready || result.NeedsRequest != 0 || result.RequestsAcknowledged != 0 ||
			result.EarliestExpiryUnix != start.Add(earliest).Unix() || len(result.Parts) != len(parts) ||
			result.Parts[len(windows)].State != "ONLINE" {
			t.Fatalf("window changed during metadata check: windows=%v result=%+v calls=%d err=%v", windows, result, calls, err)
		}
		for i, window := range windows {
			if p := result.Parts[i]; p.State != "AVAILABLE" || p.ExpiresUnix != start.Add(window).Unix() {
				t.Fatalf("unexpected payload observation for window %v: %+v", window, p)
			}
		}
	}
	synctest.Test(t, func(t *testing.T) {
		checkWindow(t, []time.Duration{time.Minute}, time.Minute, 500*time.Millisecond)
	})
	// Leave room for the request gate between the two payload HEADs.
	const short, long = time.Minute + time.Second, 10 * time.Minute
	for _, windows := range [][]time.Duration{{short, long}, {long, short}} {
		synctest.Test(t, func(t *testing.T) {
			checkWindow(t, windows, short, 1500*time.Millisecond)
		})
	}
}
