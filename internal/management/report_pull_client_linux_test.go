package management

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/peer"
)

func pullTestClient(t *testing.T, f *fixture, serverKey ed25519.PrivateKey, handler http.HandlerFunc) *ReportClient {
	t.Helper()
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	must(t, err)
	ca, err = x509.ParseCertificate(der)
	must(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cert := func(key ed25519.PrivateKey, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2 + int64(usage)), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
		must(t, err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	collector := identity(pub)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		s := req.TLS
		if s == nil || s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || peer.Identity(s.PeerCertificates[0]) != collector {
			t.Error("missing authenticated collector")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handler(w, req)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert(serverKey, x509.ExtKeyUsageServerAuth)},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := NewReportClient(server.URL, f.e.Node, collector, cert(key, x509.ExtKeyUsageClientAuth), roots, 5*time.Second)
	must(t, err)
	t.Cleanup(client.Close)
	return client
}

func TestCollectReportLostAcknowledgementReplaysDurableObservation(t *testing.T) {
	f := newFixture(t)
	f.e.Revision = 3
	f.enroll(t)
	tenant, node, domain := f.e.Tenant, f.e.Node, id("domain")
	ctx := t.Context()
	observed := time.Now().Unix() - 90
	raw := f.report(t, 7, observed)
	// The pending report still describes configuration 1 after the policy advances.
	cfg := configFixture(t, f)
	cfg.Revision = 2
	input := configurationMutation(t, f, cfg, "newer configuration", 0)
	preview, err := f.r.PreviewConfiguration(ctx, f.p, tenant, node, input)
	must(t, err)
	input.PreviewDigest = preview.CandidateDigest
	_, err = f.r.ApplyConfiguration(ctx, f.p, tenant, node, input)
	must(t, err)
	want := reportReceipt(raw, observed)
	ack, err := json.Marshal(want)
	must(t, err)
	request := `{"format":"outpost-report-pull-request-1","tenant":"` + tenant + `","node":"` + node + `","domain":"` + domain + `","enrollmentRevision":3}`
	path := "/v1/" + domain + "/management-report"
	var posts, puts, commits atomic.Int32
	countCommit := func(point string) error {
		if point == "management-report-pointer-durable" {
			commits.Add(1)
		}
		return nil
	}
	f.r.Fault = countCommit
	c := pullTestClient(t, f, f.node, func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(io.LimitReader(req.Body, 4097))
		if err != nil || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("X-Outpost-Request") != "1" {
			t.Error("unexpected request headers or body", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch {
		case req.Method == http.MethodPost && req.RequestURI == path && string(body) == request:
			posts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		case req.Method == http.MethodPut && req.RequestURI == path+"/receipt" && bytes.Equal(body, ack):
			if commits.Load() != 1 {
				t.Error("receipt sent before durable publication or after a duplicate commit")
			}
			if puts.Add(1) == 1 {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected report request", req.Method, req.RequestURI)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if got, err := f.r.CollectReport(ctx, c, tenant, node, domain); !errors.Is(err, ErrUnavailable) || got != (Receipt{}) || puts.Load() != 1 {
		t.Fatal("lost response treated as successful delivery", got, err)
	}
	f.reopen(t)
	f.r.Fault = countCommit
	view, err := f.r.Report(ctx, f.p, tenant, node, domain, time.Second)
	must(t, err)
	if view.State != "STALE" || view.Sequence != 7 || view.ConfigurationRevision != 1 || view.ObservedUnix != observed || view.DocumentDigest != want.RequestDigest {
		t.Fatal("lost or refreshed the original observation", view)
	}
	got, err := f.r.CollectReport(ctx, c, tenant, node, domain)
	must(t, err)
	if got != want || posts.Load() != 2 || puts.Load() != 2 || commits.Load() != 1 {
		t.Fatal("replay changed receipt or repeated publication", got, posts.Load(), puts.Load(), commits.Load())
	}
}

func TestCollectReportRejectsUnboundOrMalformedResponses(t *testing.T) {
	f := newFixture(t)
	f.e.Domains = append(f.e.Domains, DomainAdmission{Domain: id("second-domain"), Repository: id("second-repository"), Epoch: 1})
	f.enroll(t)
	tenant, node, domain := f.e.Tenant, f.e.Node, id("domain")
	valid := f.report(t, 1, time.Now().Unix()-10)
	report, err := VerifyReport(valid, f.e, time.Now())
	must(t, err)
	report.Domain = id("second-domain")
	other, err := SignReport(report, f.e, f.node, time.Now())
	must(t, err)
	report.Domain = domain
	report.Signature[0] ^= 1
	forged, err := json.Marshal(report)
	must(t, err)
	var requests atomic.Int32
	wrongPin := pullTestClient(t, f, f.options.Signer, func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	})
	if _, err := f.r.CollectReport(t.Context(), wrongPin, tenant, node, domain); !errors.Is(err, ErrDenied) || requests.Load() != 0 {
		t.Fatal("collector sent a request to the wrong server identity", err)
	}
	for _, tc := range []struct {
		name            string
		status          int
		media, encoding string
		body            []byte
		want            error
	}{
		{"other enrolled domain", 200, "application/json", "", other, ErrDenied},
		{"invalid signature", 200, "application/json", "", forged, ErrDenied},
		{"noncanonical", 200, "application/json", "", append(bytes.Clone(valid), '\n'), ErrInvalid},
		{"wrong media", 200, "text/plain", "", valid, ErrInvalid},
		{"encoded", 200, "application/json", "gzip", valid, ErrInvalid},
		{"oversize", 200, "application/json", "", nil, ErrInvalid},
		{"forbidden", 403, "", "", nil, ErrDenied},
		{"conflict", 409, "", "", nil, ErrConflict},
		{"busy", 429, "", "", nil, ErrCapacity},
		{"offline", 503, "", "", nil, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := pullTestClient(t, f, f.node, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodPost {
					t.Error("acknowledged rejected response")
				}
				if tc.media != "" {
					w.Header().Set("Content-Type", tc.media)
				}
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				if tc.name == "oversize" {
					w.Header().Set("Content-Length", strconv.Itoa(MaxReport+1))
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			})
			if receipt, err := f.r.CollectReport(t.Context(), c, tenant, node, domain); receipt != (Receipt{}) || !errors.Is(err, tc.want) {
				t.Fatal("unexpected response", receipt, err)
			}
		})
	}
	for _, d := range f.e.Domains {
		if _, err := f.r.Report(t.Context(), f.p, tenant, node, d.Domain, time.Minute); !errors.Is(err, ErrUnavailable) {
			t.Fatal("unexpected publication", d.Domain, err)
		}
	}
}

func TestCollectReportRechecksEnrollmentBeforePublication(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	tenant, node, domain := f.e.Tenant, f.e.Node, id("domain")
	report := f.report(t, 1, time.Now().Unix()-10)
	revoked := f.e
	revoked.Revision++
	revoked.Revoked = true
	raw, err := SignEnrollment(revoked, f.owner)
	must(t, err)
	var requests atomic.Int32
	c := pullTestClient(t, f, f.node, func(w http.ResponseWriter, req *http.Request) {
		if requests.Add(1) != 1 || req.Method != http.MethodPost {
			t.Error("unexpected request outside the permitted pull")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// Revocation must be able to take the registry lock during the POST.
		if _, err := f.r.ApplyEnrollment(req.Context(), f.p, id("revoke during pull"), "REVOKE", raw, f.e.Revision); err != nil {
			t.Error("could not revoke in flight", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(report)
	})
	ctx := t.Context()
	for _, scope := range []Scope{{id("other-tenant"), domain}, {tenant, id("missing-domain")}, {tenant, "../"}} {
		if _, err := f.r.CollectReport(ctx, c, scope.Tenant, node, scope.Domain); !errors.Is(err, ErrDenied) || requests.Load() != 0 {
			t.Fatal("unapproved scope reached the receiver", err)
		}
	}
	for range 2 {
		if got, err := f.r.CollectReport(ctx, c, tenant, node, domain); !errors.Is(err, ErrDenied) || got != (Receipt{}) || requests.Load() != 1 {
			t.Fatal("revocation failed to stop publication or further requests", got, err, requests.Load())
		}
	}
	if _, err := f.r.Report(ctx, f.p, tenant, node, domain, time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatal("revoked report published", err)
	}
}

func TestCollectReportNoReceiptOnPublicationFailure(t *testing.T) {
	f := newFixture(t)
	f.enroll(t)
	raw := f.report(t, 1, time.Now().Unix()-10)
	var puts atomic.Int32
	c := pullTestClient(t, f, f.node, func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPut {
			puts.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	stop := errors.New("stop before publication")
	f.r.Fault = func(point string) error {
		if point == "management-report-slot-durable" {
			return stop
		}
		return nil
	}
	collect := func(ctx context.Context) (Receipt, error) {
		return f.r.CollectReport(ctx, c, f.e.Tenant, f.e.Node, id("domain"))
	}
	if got, err := collect(t.Context()); !errors.Is(err, stop) || got != (Receipt{}) || puts.Load() != 0 {
		t.Fatal("uncommitted report acknowledged", got, err)
	}
	f.r.Fault = nil
	if got, err := collect(t.Context()); !errors.Is(err, ErrInvalid) || got != (Receipt{}) || puts.Load() != 1 {
		t.Fatal("accepted wrong acknowledgement status", got, err)
	}
}
