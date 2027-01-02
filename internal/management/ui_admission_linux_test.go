package management

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/peer"
)

type uiAdmissionProbe struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	done    chan struct{}
}

// The handler sets its response deadline before attempting admission.
func (w *uiAdmissionProbe) SetWriteDeadline(time.Time) error {
	close(w.entered)
	return nil
}

func startUIRequest(h http.Handler, r *http.Request) *uiAdmissionProbe {
	w := &uiAdmissionProbe{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	go func() {
		defer close(w.done)
		h.ServeHTTP(w, r)
	}()
	return w
}

func waitUIEvent(t *testing.T, event <-chan struct{}, phase string) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(time.Second):
		t.Fatalf("no response progress during %s", phase)
	}
}

func uiAdmissionLeaf(t *testing.T) *x509.Certificate {
	t.Helper()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	spki, err := x509.MarshalPKIXPublicKey(key)
	must(t, err)
	return &x509.Certificate{RawSubjectPublicKeyInfo: spki, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
}

// Hold real session responses after admission. Neither session nor embedded
// asset handlers need an enrolled registry or a network listener.
func holdUIAdmissionSlots(t *testing.T, concurrency int, extra ...Principal) (*httpService, func(string) *http.Request, func()) {
	t.Helper()
	leaf := uiAdmissionLeaf(t)
	get := func(path string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		return r
	}
	p := Principal{Actor: peer.Identity(leaf), Roles: []string{"owner"}, Scopes: []Scope{{Tenant: id("tenant"), Domain: id("domain")}}}
	h, err := Handler(&Registry{}, HTTPOptions{Principals: append([]Principal{p}, extra...), Origin: "https://management.invalid",
		Concurrency: concurrency, Timeout: 5 * time.Second, ReportMaxAge: time.Minute})
	must(t, err)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	for range concurrency {
		w := heldCommandHTTPResponse{httptest.NewRecorder(), make(chan struct{}), release}
		go h.ServeHTTP(w, get("/api/v1/session"))
		waitUIEvent(t, w.ready, "occupying ordinary slots")
		if w.Code != http.StatusOK {
			t.Fatalf("session failed to occupy an ordinary slot, status %d", w.Code)
		}
	}
	return h.(*httpService), get, unblock
}

func checkUIAdmission(t *testing.T, h *httpService, active, waiting int) {
	t.Helper()
	synctest.Wait()
	if len(h.slots) != active || len(h.uiWaiters) != waiting ||
		len(h.large)+len(h.controls)+len(h.commandDelivery) != 0 {
		t.Fatalf("unexpected admission counts, active %d, waiting %d, large %d, controls %d, delivery %d",
			len(h.slots), len(h.uiWaiters), len(h.large), len(h.controls), len(h.commandDelivery))
	}
}

func checkUIBusy(t *testing.T, w *uiAdmissionProbe, name string) {
	t.Helper()
	synctest.Wait()
	select {
	case <-w.done:
		var failure httpFailure
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" ||
			decodeHTTP(w.Body.Bytes(), &failure, 128) != nil ||
			failure.Format != "outpost-management-error-1" || failure.Code != "BUSY" {
			t.Fatalf("%s did not return the busy response, status %d", name, w.Code)
		}
	default:
		t.Fatalf("%s is still waiting", name)
	}
}

func TestManagementUIParallelModuleAdmission(t *testing.T) {
	for _, concurrency := range []int{1, 2} {
		t.Run(strconv.Itoa(concurrency), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, get, unblock := holdUIAdmissionSlots(t, concurrency)
				defer unblock()
				paths := []string{"/ui/locales.js", "/ui/journal.js", "/ui/recovery-list.js", "/ui/retention.js", "/ui/retention-panel.js"}
				var modules []*uiAdmissionProbe
				for _, path := range paths {
					modules = append(modules, startUIRequest(h, get(path)))
				}
				for i, w := range modules {
					waitUIEvent(t, w.entered, paths[i])
				}
				// Every handler has now reached its admission decision or blocked
				// waiting for capacity. No clock advance or scheduler guess is needed.
				checkUIAdmission(t, h, concurrency, len(paths))
				checkUIBusy(t, startUIRequest(h, get("/api/v1/session")), "ordinary API")
				unblock()
				for i, w := range modules {
					waitUIEvent(t, w.done, paths[i])
					if w.Code != http.StatusOK {
						t.Errorf("%s returned status %d", paths[i], w.Code)
						continue
					}
					want, err := interfaceFiles.ReadFile(paths[i][1:])
					must(t, err)
					if w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || !bytes.Equal(w.Body.Bytes(), want) {
						t.Errorf("unexpected module response for %s", paths[i])
					}
				}
				checkUIAdmission(t, h, 0, 0)
			})
		})
	}
}

func TestManagementUIWaiterLimitAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, get, unblock := holdUIAdmissionSlots(t, 1)
		defer unblock()
		if cap(h.uiWaiters) != 12 || cap(h.slots) != 1 {
			t.Fatal("unexpected waiting or active capacity")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := startUIRequest(h, get("/").WithContext(ctx))
		waiting := make([]*uiAdmissionProbe, 0, maxUIWaiters)
		for range maxUIWaiters - 1 {
			waiting = append(waiting, startUIRequest(h, get("/ui/app.js")))
		}
		checkUIAdmission(t, h, 1, maxUIWaiters)
		checkUIBusy(t, startUIRequest(h, get("/ui/app.css")), "excess asset")
		checkUIAdmission(t, h, 1, maxUIWaiters)
		cancel()
		checkUIBusy(t, first, "canceled asset")
		checkUIAdmission(t, h, 1, maxUIWaiters-1)
		waiting = append(waiting, startUIRequest(h, get("/ui/app.css")))
		checkUIAdmission(t, h, 1, maxUIWaiters)
		unblock()
		for _, w := range waiting {
			waitUIEvent(t, w.done, "draining the full queue")
			if w.Code != http.StatusOK {
				t.Fatalf("queued asset returned status %d", w.Code)
			}
		}
		checkUIAdmission(t, h, 0, 0)
	})
}

func TestManagementUIWaiterDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, get, unblock := holdUIAdmissionSlots(t, 1)
		defer unblock()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		short := startUIRequest(h, get("/ui/app.css").WithContext(ctx))
		normal := startUIRequest(h, get("/"))
		checkUIAdmission(t, h, 1, 2)
		// Only the virtual clock moves. The active writer stays blocked.
		time.Sleep(time.Second)
		checkUIBusy(t, short, "caller deadline")
		checkUIAdmission(t, h, 1, 1)
		time.Sleep(h.timeout - time.Second)
		checkUIBusy(t, normal, "handler deadline")
		checkUIAdmission(t, h, 1, 0)
		unblock()
		checkUIAdmission(t, h, 0, 0)
	})
}

func TestManagementUIWaiterEligibility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		node := uiAdmissionLeaf(t)
		h, get, unblock := holdUIAdmissionSlots(t, 1, Principal{
			Actor: peer.Identity(node), Roles: []string{"node"}, Scopes: []Scope{{Tenant: id("tenant"), Domain: id("domain")}},
		})
		defer unblock()
		reject := func(name string, r *http.Request) {
			t.Helper()
			checkUIBusy(t, startUIRequest(h, r), name)
			checkUIAdmission(t, h, 1, 0)
		}
		const path = "/ui/app.js"
		reject("API", get("/api/v1/session"))
		reject("unlisted asset", get("/ui/unknown.js"))
		reject("path suffix", get(path+"/extra"))
		reject("query", get(path+"?version=1"))
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			r := get(path)
			r.Method = method
			r.Header.Set("X-Outpost-Request", "1")
			reject(method, r)
		}
		body := get(path)
		body.Body, body.ContentLength = io.NopCloser(bytes.NewReader([]byte("x"))), 1
		reject("request body", body)
		chunked := get(path)
		chunked.TransferEncoding = []string{"chunked"}
		reject("chunked transfer", chunked)
		plain := get(path)
		plain.TLS = nil
		reject("plain HTTP", plain)
		unverified := get(path)
		unverified.TLS.VerifiedChains = nil
		reject("unverified client", unverified)
		for name, leaf := range map[string]*x509.Certificate{"unconfigured actor": uiAdmissionLeaf(t), "node role": node} {
			r := get(path)
			r.TLS.PeerCertificates = []*x509.Certificate{leaf}
			r.TLS.VerifiedChains = [][]*x509.Certificate{{leaf}}
			reject(name, r)
		}
		unblock()
		checkUIAdmission(t, h, 0, 0)
	})
}
