package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
)

// Both children get the same synthetic transport identity over stdin. Neither
// receives a job, a signed configuration or the file decryption key.
type offlineSenderInput struct {
	Directory, Node, CenterURL, CenterID, Operation string
	Owner                                           ed25519.PublicKey
	CA, Certificate                                 []byte
	Key                                             ed25519.PrivateKey
}

func runOfflineSender(t *testing.T) {
	t.Helper()
	var in offlineSenderInput
	must(t, json.NewDecoder(io.LimitReader(os.Stdin, 64<<10)).Decode(&in))
	ca, err := x509.ParseCertificate(in.CA)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cert := tls.Certificate{Certificate: [][]byte{in.Certificate}, PrivateKey: in.Key}
	fetcher, err := control.NewFetcher(in.CenterURL, in.CenterID, in.Node, cert, roots, 5*time.Second)
	must(t, err)
	t.Cleanup(fetcher.Close)
	w, err := Open(Options{
		Directory: in.Directory, Node: in.Node, Owner: in.Owner,
		Certificate: cert, Roots: roots, Fetcher: fetcher,
	})
	must(t, err)
	t.Cleanup(func() { must(t, w.Close()) })
	stop := start(t, w)
	waitFor(t, 60*time.Second, func() bool { return complete(w, in.Operation) })
	stop()
}

func TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore(t *testing.T) {
	if os.Getenv("OUTPOST_OFFLINE_SENDER_CHILD") == "1" {
		runOfflineSender(t)
		return
	}
	f := newFixture(t)
	ctx := t.Context()
	source, target := f.nodes[0], f.nodes[1]
	push, _ := f.jobs()
	f.cfg.Limits.AttemptMillis = 60000

	// Hold only the first publication. No completion can reach the receiver
	// before the first process dies, even if the request is retried.
	var hold, wrongIdentity atomic.Bool
	var wrongHandshakes, wrongRequests atomic.Int32
	reached, disconnected := make(chan struct{}), make(chan struct{})
	var entered atomic.Bool
	hold.Store(true)
	receiver, err := target.HTTPServer()
	must(t, err)
	other, otherID := f.ca.node(t)
	otherTLS, err := control.ServerTLS(other, f.ca.pool, otherID)
	must(t, err)
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wrongIdentity.Load() {
			wrongRequests.Add(1)
			http.Error(w, "unexpected recipient", http.StatusForbidden)
			return
		}
		if hold.Load() && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete") &&
			r.Header.Get("Outpost-Operation") == push.Operation {
			if !entered.CompareAndSwap(false, true) {
				http.Error(w, "publication held", http.StatusServiceUnavailable)
				return
			}
			_, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, generation.MaxCatalog))
			if err != nil {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			close(reached)
			select {
			case <-r.Context().Done():
				close(disconnected)
			case <-ctx.Done():
			}
			return
		}
		receiver.Handler.ServeHTTP(w, r)
	}))
	endpoint.TLS = receiver.TLSConfig.Clone()
	endpoint.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if wrongIdentity.Load() {
			wrongHandshakes.Add(1)
			return otherTLS, nil
		}
		return nil, nil
	}
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	f.cfg.Nodes[1].Endpoint = endpoint.URL
	f.config(t, 1, []control.Job{push})
	stopTarget := start(t, target)
	wait(t, func() bool {
		target.mu.Lock()
		defer target.mu.Unlock()
		return target.active != nil
	})

	cfg := f.cfg
	cfg.Node, cfg.Domains, cfg.Jobs = source.node, []control.Domain{f.domain}, []control.Job{push}
	signed, err := control.Sign(cfg, f.owner)
	must(t, err)
	cert, centerID := f.ca.node(t)
	var deliveries atomic.Int32
	center := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/config/"+source.node ||
			peer.Identity(r.TLS.PeerCertificates[0]) != source.node {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		deliveries.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signed)
	}))
	center.TLS, err = control.ServerTLS(cert, f.ca.pool, centerID)
	must(t, err)
	center.StartTLS()
	t.Cleanup(center.Close)
	input, err := json.Marshal(offlineSenderInput{
		Directory: source.dir, Node: source.node, Owner: source.owner,
		CA: f.ca.cert.Raw, Certificate: source.cert.Certificate[0], Key: source.cert.PrivateKey.(ed25519.PrivateKey),
		CenterURL: center.URL, CenterID: centerID, Operation: push.Operation,
	})
	must(t, err)
	launch := func() (*exec.Cmd, <-chan error) {
		t.Helper()
		run, cancel := context.WithTimeout(ctx, 75*time.Second)
		cmd := exec.CommandContext(run, os.Args[0], "-test.run=^TestWorkerOfflineProcessRestartPreservesQueuePinAndRestore$", "-test.count=1")
		cmd.Env = append(os.Environ(), "OUTPOST_OFFLINE_SENDER_CHILD=1")
		cmd.Stdin = bytes.NewReader(input)
		if err := cmd.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait(); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		return cmd, done
	}

	// The parent never runs the sender. Its open handles only read durable state.
	job := func() JobState {
		t.Helper()
		state, err := source.Status(ctx)
		must(t, err)
		j := state.Jobs[push.Operation]
		if state.Revision != cfg.Revision || len(state.Jobs) != 1 || j.Binding != binding(push) ||
			j.Job.Operation != push.Operation || j.Job.Generation != f.generation {
			t.Fatal("sender operation lost or rebound")
		}
		return j
	}
	replica := func(w *Worker) *generation.Replica {
		t.Helper()
		r, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
		must(t, err)
		return r
	}
	status := func(w *Worker) generation.Status {
		t.Helper()
		r := replica(w)
		defer r.Close()
		s, err := r.Status(ctx)
		must(t, err)
		return s
	}
	first, exited := launch()
	select {
	case <-reached:
	case err := <-exited:
		t.Fatalf("sender exited before publication: %v", err)
	case <-time.After(45 * time.Second):
		t.Fatal("sender never reached publication")
	}
	center.Close()
	pins := status(source).Pins
	if deliveries.Load() == 0 || len(pins) != 1 {
		t.Fatal("missing initial policy delivery or sender protection")
	}
	for _, pin := range pins {
		if pin.Kind != "generation" || pin.Generation != f.generation {
			t.Fatal("wrong transfer pin")
		}
	}
	must(t, first.Process.Kill())
	var exit *exec.ExitError
	if !errors.As(<-exited, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("owned sender did not exit on SIGKILL")
	}
	select {
	case <-disconnected:
	case <-time.After(10 * time.Second):
		t.Fatal("publication request survived process loss")
	}
	checkPending := func() {
		t.Helper()
		cached, err := source.cache.Raw(ctx)
		must(t, err)
		origin, staged := status(source), status(target)
		if !bytes.Equal(cached, signed) || origin.LatestComplete != f.generation || !maps.Equal(origin.Pins, pins) ||
			staged.LatestComplete != "" || len(staged.Receiving) != 1 || staged.Receiving[0] != f.generation {
			t.Fatal("policy, generation pin or unpublished receiver changed")
		}
	}
	crashed := job()
	if crashed.Phase != "RUNNING" || crashed.Attempts != 1 || len(crashed.Receipt) != 0 {
		t.Fatal("missing interrupted durable job")
	}
	checkPending()
	wrongIdentity.Store(true)
	hold.Store(false)
	_, restarted := launch()
	var failed JobState
	waitFor(t, 30*time.Second, func() bool {
		select {
		case err := <-restarted:
			t.Fatalf("restarted sender exited before refusal: %v", err)
		default:
		}
		failed = job()
		return failed.Phase == "RETRY_WAIT"
	})
	if failed.Attempts <= crashed.Attempts || len(failed.Receipt) != 0 || wrongHandshakes.Load() == 0 || wrongRequests.Load() != 0 {
		t.Fatal("unknown recipient was not refused at the TLS boundary")
	}
	checkPending()
	wrongIdentity.Store(false)
	must(t, <-restarted)
	stopTarget()
	endpoint.Close()
	done := job()
	var result peer.Result
	must(t, json.Unmarshal(done.Receipt, &result))
	if done.Phase != "COMPLETE" || done.Attempts <= failed.Attempts ||
		result.TargetReceipt == nil || result.TargetReceipt.Verification != "target-window-read" ||
		result.Receipt.Verification != "client-full-readback" || result.Counters.ReadbackBytes == 0 ||
		result.Counters.ObjectBytesSubmitted != 0 || result.CleanupPending || len(status(source).Pins) != 0 {
		t.Fatal("retry did not verify staged data and release the original pin")
	}
	for _, receipt := range []peer.Receipt{result.Receipt, *result.TargetReceipt} {
		if receipt.Operation != push.Operation || receipt.Generation != f.generation || receipt.Target != target.node || receipt.CatalogDigest != f.generation {
			t.Fatal("receipt mismatch after process restart")
		}
	}

	// The center and both transfer endpoints are now offline.
	local := replica(target)
	defer local.Close()
	must(t, local.VerifyComplete(ctx, f.generation))
	kit := filepath.Join(f.base, "process-offline-kit")
	must(t, local.ExportKit(ctx, f.generation, f.version, kit))
	owner := f.dataOwner
	owner.SigningKey = nil
	reader, err := filekit.OpenStore(kit, owner, false)
	must(t, err)
	defer reader.Close()
	out := filepath.Join(f.base, "process-offline-restore")
	_, err = reader.Restore(ctx, f.version, out)
	must(t, err)
	got, err := os.ReadFile(filepath.Join(out, "dataset/данные.bin"))
	must(t, err)
	if !bytes.Equal(got, f.content) {
		t.Fatal("offline target restore differs")
	}
}
