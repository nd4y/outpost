package telemetry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// The synthetic client identity travels only through the child's stdin.
// The child can connect only to the loopback port of the parent fixture.
type interruptedDelivery struct {
	Directory string
	Target    string
	Port      uint16
	Chain     [][]byte
	Seed      []byte
}

func sendInterruptedLog(t *testing.T) {
	t.Helper()
	var in interruptedDelivery
	if err := json.NewDecoder(io.LimitReader(os.Stdin, MaxFrame)).Decode(&in); err != nil {
		t.Fatal(err)
	}
	if len(in.Chain) != 2 || len(in.Seed) != ed25519.SeedSize || in.Port == 0 {
		t.Fatal("invalid child fixture")
	}
	leaf, err := x509.ParseCertificate(in.Chain[0])
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(in.Chain[1])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	endpoint := fmt.Sprintf("https://127.0.0.1:%d", in.Port)
	o := fixtureOptions(in.Directory)
	o.Initialize = false
	o.Signer = ed25519.NewKeyFromSeed(in.Seed)
	o.Target, o.Binding = in.Target, storage.Hash([]byte(endpoint))
	cert := tls.Certificate{Certificate: in.Chain, PrivateKey: o.Signer, Leaf: leaf}
	client, err := NewClient(endpoint, cert, roots, peer.Identity(leaf), o.Target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	q := fixtureOpen(t, o)
	_, err = q.Deliver(t.Context(), client)
	t.Fatalf("interrupted delivery returned before SIGKILL: %v", err)
}

func TestTelemetrySIGKILLRetriesOnlyUnsettledSignal(t *testing.T) {
	const childEnv = "OUTPOST_TELEMETRY_INFLIGHT_CHILD"
	if os.Getenv(childEnv) == "1" {
		sendInterruptedLog(t)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	type request struct {
		path, node string
		body       []byte
		at         int64
		done       <-chan struct{}
	}
	requests := make(chan request, 3)
	var calls atomic.Int32
	server, client, cert, _ := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			t.Error("expected a mutually authenticated POST")
			return
		}
		at := time.Now().Unix()
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxFrame+1))
		if err != nil || len(body) > MaxFrame {
			t.Error("invalid request body")
			return
		}
		n := calls.Add(1)
		select {
		case requests <- request{r.URL.Path, peer.Identity(r.TLS.PeerCertificates[0]), body, at, r.Context().Done()}:
		default:
			t.Error("unexpected extra delivery")
		}
		if n == 2 {
			// The sink has read the complete log. Hold the response until the
			// sender is gone, so its acknowledgement is genuinely unknown.
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	node := peer.Identity(cert.Leaf)
	checkRequest := func(want Message, earliest int64) <-chan struct{} {
		t.Helper()
		select {
		case got := <-requests:
			if got.node != node || got.path != "/v1/"+want.Signal || !bytes.Equal(got.body, want.Body) || got.at < earliest {
				t.Fatal("unexpected identity, signal, request bytes or delivery time")
			}
			return got.done
		case <-ctx.Done():
			t.Fatal("missing delivery", ctx.Err())
			return nil
		}
	}
	o := fixtureOptions(filepath.Join(t.TempDir(), "queue"))
	o.Signer = cert.PrivateKey.(ed25519.PrivateKey)
	o.Target, o.Binding = peer.Identity(server.Certificate()), storage.Hash([]byte(server.URL))
	record := fixtureRecord()
	record.Metrics = []Metric{{Name: "space_free_bytes"}}
	want, err := Encode(node, o.Domain, record)
	if err != nil || len(want) != 2 || want[0].Signal != "metrics" || want[1].Signal != "logs" {
		t.Fatal("expected metrics and logs in one frame", err)
	}
	q := fixtureOpen(t, o)
	if err := q.Enqueue(ctx, 1, record); err != nil {
		t.Fatal(err)
	}
	s, err := q.Deliver(ctx, client)
	if err != nil || s.Accepted != 1 || s.Pending != 1 || s.Digest != want[1].Digest || s.Attempts != 0 {
		t.Fatal("metrics acknowledgement did not select the log", s, err)
	}
	checkRequest(want[0], 0)
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	o.Initialize = false
	journalBytes := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(o.Directory, "queue.json"))
		if err != nil || len(raw) == 0 || len(raw) > o.MaxBytes {
			t.Fatal("invalid journal", err)
		}
		return raw
	}
	port := server.Listener.Addr().(*net.TCPAddr).Port
	input, err := json.Marshal(interruptedDelivery{o.Directory, o.Target, uint16(port), cert.Certificate, o.Signer.Seed()})
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTelemetrySIGKILLRetriesOnlyUnsettledSignal$")
	child.Env = append(os.Environ(), childEnv+"=1")
	child.Stdin = bytes.NewReader(input)
	started := time.Now().Unix()
	var detail bytes.Buffer
	child.Stderr = &detail
	child.Stdout = &detail
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
		if t.Failed() && detail.Len() > 0 {
			t.Logf("delivery child: %.1024s", detail.String())
		}
	}()
	inflight := checkRequest(want[1], 0)
	received := time.Now().Unix()
	before := journalBytes()
	select {
	case <-inflight:
		t.Fatal("log request ended before the crash")
	default:
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if !errors.As(child.Wait(), &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatal("child did not terminate at the requested SIGKILL boundary")
	}

	reopened := fixtureOpen(t, o)
	pending, err := reopened.Status(ctx)
	if err != nil || !bytes.Equal(before, journalBytes()) || pending.Cursor != 1 || pending.Position != 1 ||
		pending.Accepted != 1 || pending.Pending != 1 || pending.Attempts != 1 || pending.NotBefore < started+1 || pending.NotBefore > received+2 ||
		pending.Signal != "logs" || pending.Digest != want[1].Digest || pending.Blocked != "" {
		t.Fatal("reopening changed the uncertain delivery", pending, err)
	}
	// Try immediately. A slow restart may already have crossed NotBefore.
	// Check the receive time on both paths without editing the signed queue.
	retry := sendFunc(func(c context.Context, message Message) Outcome {
		if time.Now().Unix() < pending.NotBefore {
			t.Error("delivery started before the persisted retry deadline")
		}
		return client.Send(c, message)
	})
	final, err := reopened.Deliver(ctx, retry)
	if err == nil && final.Pending > 0 {
		if final != pending || calls.Load() != 2 || !bytes.Equal(before, journalBytes()) {
			t.Fatal("an early retry changed the pending delivery")
		}
		select {
		case <-time.After(time.Until(time.Unix(pending.NotBefore, 0))):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		final, err = reopened.Deliver(ctx, retry)
	}
	if err != nil || final.Cursor != 1 || final.Pending != 0 || final.Accepted != 2 || final.Discarded != 0 {
		t.Fatal("unsettled log did not drain", final, err)
	}
	checkRequest(want[1], pending.NotBefore)
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	again := fixtureOpen(t, o)
	if got, err := again.Deliver(ctx, client); err != nil || got != final || calls.Load() != 3 {
		t.Fatal("settled signal replayed on restart", got, err)
	}
	t.Log("TELEMETRY_INFLIGHT_PASS metrics=1 logs=2 accepted=2 pending=0 sameTarget=true sameRequest=true")
}
