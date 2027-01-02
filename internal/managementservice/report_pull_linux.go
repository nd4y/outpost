package managementservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const (
	reportPullFormat = "outpost-report-pull-client-1"
	pullStateFormat  = "outpost-report-pull-state-1"
	pullFile         = "report-pull.json"
)

// reportPullProfile is a local transport allowlist, not a schedule grant.
// No client of the HTTP service can supply or change any of these values.
type reportPullProfile struct {
	Format          string `json:"format"`
	Tenant          string `json:"tenant"`
	Node            string `json:"node"`
	Domain          string `json:"domain"`
	Endpoint        string `json:"endpoint"`
	Identity        string `json:"identity"`
	CertificateFile string `json:"certificateFile"`
	PrivateKeyFile  string `json:"privateKeyFile"`
	CAFile          string `json:"caFile"`
	IntervalSeconds int    `json:"intervalSeconds"`
}

type pullState struct {
	Format    string                      `json:"format"`
	Service   string                      `json:"service"`
	Binding   string                      `json:"binding"`
	Actor     string                      `json:"actor,omitempty"`
	Status    management.ReportPullStatus `json:"status"`
	Signature []byte                      `json:"signature,omitempty"`
}

type reportPull struct {
	s       *Service
	profile reportPullProfile
	binding string
	client  *management.ReportClient
	leaf    *x509.Certificate

	// One execution lease covers all durable transitions. Never hold mu over
	// the network. Readers can observe ACTIVE and competing writers fail CAS.
	mu      sync.Mutex
	latest  pullState
	running bool
}

// EnableReportPull provisions a disabled-by-default collector before Run.
// The owner separately authorizes polling through the scoped control API.
func (s *Service) EnableReportPull(path string) error {
	if s.pull != nil || !filepath.IsAbs(path) {
		return management.ErrInvalid
	}
	raw, e := worker.ReadPrivate(path, 65536)
	if e != nil {
		return e
	}
	var p reportPullProfile
	if worker.DecodeInput(raw, &p, 65536) != nil || p.Format != reportPullFormat ||
		!storage.ID(p.Tenant) || !storage.ID(p.Node) || !storage.ID(p.Domain) || !storage.ID(p.Identity) ||
		!policy.Endpoint(p.Endpoint) || p.IntervalSeconds < 30 || p.IntervalSeconds > 86400 ||
		!filepath.IsAbs(p.CertificateFile) || !filepath.IsAbs(p.PrivateKeyFile) || !filepath.IsAbs(p.CAFile) {
		return management.ErrInvalid
	}
	if p.Identity == p.Node || p.Identity == s.p.Local.Node || p.Identity == command.Identity(s.p.Local.Owner) ||
		p.Node == s.p.Local.Node || len(s.p.Relays[p.Identity]) != 0 {
		return management.ErrDenied
	}
	for _, principal := range s.p.Principals {
		if p.Identity == principal.Actor {
			return management.ErrDenied
		}
	}
	cert, roots, e := (worker.Bootstrap{CertificateFile: p.CertificateFile, PrivateKeyFile: p.PrivateKeyFile, CAFile: p.CAFile}).TLS()
	if e != nil {
		return e
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return e
	}
	chain := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		issuer, e := x509.ParseCertificate(der)
		if e != nil {
			return e
		}
		chain.AddCert(issuer)
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil || leaf.IsCA {
		return management.ErrDenied
	}
	client, e := management.NewReportClient(p.Endpoint, p.Node, p.Identity, cert, roots, s.p.options().Timeout)
	if e != nil {
		return e
	}
	binding, _ := json.Marshal(struct {
		Profile   string
		Transport reportPullProfile
	}{s.p.digest(), p})
	s.pull = &reportPull{s: s, profile: p, binding: storage.Hash(binding), client: client, leaf: leaf}
	return nil
}

func (c *reportPull) idle(revision uint64) pullState {
	p := c.profile
	return pullState{Format: pullStateFormat, Service: c.s.p.Local.Node, Binding: c.binding, Status: management.ReportPullStatus{
		Format: management.ReportPullStatusFormat, Tenant: p.Tenant, Node: p.Node, Domain: p.Domain, Revision: revision,
		IntervalSeconds: p.IntervalSeconds, Phase: "IDLE",
	}}
}

func (c *reportPull) read() (pullState, error) {
	var v pullState
	if _, e := c.s.loadProfile(true); e != nil {
		return v, e
	}
	raw, e := c.s.state.Read(pullFile)
	if e != nil {
		return v, e
	}
	if storage.Decode(raw, &v, 65536) != nil || v.Format != pullStateFormat || v.Service != c.s.p.Local.Node ||
		!storage.ID(v.Binding) || v.Status.Format != management.ReportPullStatusFormat || v.Status.Revision == 0 || v.Status.Revision > management.MaxSafeInteger ||
		(v.Status.Enabled && !storage.ID(v.Actor)) || (!v.Status.Enabled && v.Actor != "") {
		return v, management.ErrInvalid
	}
	full, _ := json.Marshal(v)
	sig := v.Signature
	v.Signature = nil
	unsigned, _ := json.Marshal(v)
	if !bytes.Equal(full, raw) || !ed25519.Verify(c.s.signer.Public().(ed25519.PublicKey), append([]byte(pullStateFormat+"\x00"), unsigned...), sig) {
		return v, management.ErrInvalid
	}
	return v, nil
}

func (c *reportPull) save(v pullState) error {
	if v.Status.Revision >= management.MaxSafeInteger {
		return management.ErrConflict
	}
	v.Status.Revision++
	v.Signature = nil
	unsigned, _ := json.Marshal(v)
	v.Signature = ed25519.Sign(c.s.signer, append([]byte(pullStateFormat+"\x00"), unsigned...))
	raw, _ := json.Marshal(v)
	if e := c.s.state.Write(pullFile, raw); e != nil {
		return e
	}
	v.Signature = nil
	c.latest = v
	return nil
}

// prepare runs under the service lease. A changed binding cannot inherit a
// grant. Interrupted exchanges are uncertain until the worker replays them.
func (c *reportPull) prepare() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, e := c.s.loadProfile(true); e != nil {
		return e
	}
	v, e := c.read()
	if errors.Is(e, os.ErrNotExist) && v.Format == "" && c.latest.Format == "" {
		return c.save(c.idle(0))
	}
	if e != nil {
		return e
	}
	if v.Binding != c.binding {
		return c.save(c.idle(v.Status.Revision))
	}
	c.latest = v
	if v.Status.Phase == "ACTIVE" {
		v.Status.Phase, v.Status.ErrorCode = "FAILED", "UNAVAILABLE"
		return c.save(v)
	}
	return nil
}

func (c *reportPull) current() (pullState, error) {
	v, e := c.read()
	if e != nil {
		return v, e
	}
	if v.Binding != c.binding || v.Status != c.latest.Status || v.Actor != c.latest.Actor {
		return v, management.ErrConflict
	}
	return v, nil
}

func (c *reportPull) owner(actor string) (management.Principal, error) {
	for _, p := range c.s.p.Principals {
		if p.Actor == actor && p.Role("owner") && p.Allows(c.profile.Tenant, c.profile.Domain) {
			return p, nil
		}
	}
	return management.Principal{}, management.ErrDenied
}

// Check the current owner-signed destination separately from the TLS pin.
// The registry rechecks enrollment and domain fences when saving the report.
func (c *reportPull) authorize(ctx context.Context, actor string) (time.Time, error) {
	p := c.profile
	principal, e := c.owner(actor)
	if e != nil {
		return time.Time{}, e
	}
	doc, e := c.s.registry.Configuration(ctx, principal, p.Tenant, p.Node)
	if e != nil {
		return time.Time{}, e
	}
	cfg, e := control.Verify(doc.Document, c.s.p.Local.Owner, p.Node)
	if e != nil {
		return time.Time{}, management.ErrDenied
	}
	target, ok := cfg.NodeByID(p.Node)
	_, peer := cfg.NodeByID(p.Identity)
	now := time.Now()
	if !ok || peer || target.Endpoint != p.Endpoint || cfg.Active(now) != nil || !cfg.DomainActive(p.Domain, now) ||
		now.Before(c.leaf.NotBefore) || !now.Before(c.leaf.NotAfter) {
		return time.Time{}, management.ErrDenied
	}
	end := time.Unix(cfg.DomainDeadlineUnix(p.Domain), 0)
	if c.leaf.NotAfter.Before(end) {
		end = c.leaf.NotAfter
	}
	return end, nil
}

func (c *reportPull) collect(ctx context.Context, actor string) error {
	end, e := c.authorize(ctx, actor)
	if e != nil {
		return e
	}
	// Leave room for durable status and for writing the HTTP response.
	budget := c.s.p.options().Timeout * 4 / 5
	if limit, ok := ctx.Deadline(); ok && time.Until(limit) < budget {
		budget = time.Until(limit) * 4 / 5
	}
	if limit := time.Now().Add(budget); limit.Before(end) {
		end = limit
	}
	request, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	p := c.profile
	_, e = c.s.registry.CollectReport(request, c.client, p.Tenant, p.Node, p.Domain)
	return e
}

func pullFailure(e error) string {
	switch {
	case errors.Is(e, management.ErrDenied), errors.Is(e, control.ErrDenied):
		return "DENIED"
	case errors.Is(e, management.ErrConflict):
		return "CONFLICT"
	case errors.Is(e, management.ErrCapacity), errors.Is(e, statefile.ErrCapacity):
		return "CAPACITY"
	case errors.Is(e, management.ErrInvalid), errors.Is(e, statefile.ErrInvalid):
		return "INVALID"
	default:
		return "UNAVAILABLE"
	}
}

func (c *reportPull) handle(ctx context.Context, p management.Principal, tenant, node, domain string, input *management.ReportPullControl) (management.ReportPullStatus, error) {
	var empty management.ReportPullStatus
	if p.Validate() != nil || !p.Role("owner") || !p.Allows(tenant, domain) {
		return empty, management.ErrDenied
	}
	if tenant != c.profile.Tenant || node != c.profile.Node || domain != c.profile.Domain {
		return empty, management.ErrUnavailable
	}
	if _, e := c.owner(p.Actor); e != nil {
		return empty, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, e := c.current()
	if e != nil {
		return empty, e
	}
	if input == nil {
		return v.Status, nil
	}
	if input.Format != management.ReportPullControlFormat {
		return empty, management.ErrInvalid
	}
	if input.ExpectedRevision != v.Status.Revision || c.running || v.Status.Phase == "ACTIVE" {
		return empty, management.ErrConflict
	}
	switch input.Action {
	case "collect":
		return c.attempt(ctx, v, p.Actor)
	case "enable":
		if v.Status.Enabled {
			return empty, management.ErrConflict
		}
		if _, e := c.authorize(ctx, p.Actor); e != nil {
			return empty, e
		}
		v.Status.Enabled, v.Actor = true, p.Actor
	case "disable":
		// Revocation must still be possible after the remote authority expires.
		if !v.Status.Enabled {
			return empty, management.ErrConflict
		}
		v.Status.Enabled, v.Actor = false, ""
	default:
		return empty, management.ErrInvalid
	}
	if e := c.save(v); e != nil {
		return empty, e
	}
	return c.latest.Status, nil
}

// Called with mu held. Persist intent before the exchange, then release the
// mutex until both report publication and the receipt exchange have returned.
func (c *reportPull) attempt(ctx context.Context, v pullState, actor string) (management.ReportPullStatus, error) {
	var empty management.ReportPullStatus
	now := time.Now().Unix()
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	if v.Status.Revision >= management.MaxSafeInteger-1 || now < v.Status.LastAttemptUnix || now < v.Status.LastSuccessUnix {
		return empty, management.ErrConflict
	}
	v.Status.Phase, v.Status.ErrorCode, v.Status.LastAttemptUnix = "ACTIVE", "", now
	if e := c.save(v); e != nil {
		return empty, e
	}
	c.running = true
	c.mu.Unlock()
	result := c.collect(ctx, actor)
	c.mu.Lock()
	c.running = false
	v, e := c.current()
	if e != nil {
		return empty, e
	}
	if result != nil {
		v.Status.Phase, v.Status.ErrorCode = "FAILED", pullFailure(result)
	} else {
		v.Status.Phase, v.Status.LastSuccessUnix = "DELIVERED", max(now, time.Now().Unix())
	}
	if e := c.save(v); e != nil {
		return empty, e
	}
	return c.latest.Status, nil
}

func (c *reportPull) tick(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.latest.Status
	if c.running || ctx.Err() != nil {
		return nil
	}
	if st.Phase != "ACTIVE" && (!st.Enabled || time.Now().Unix() < st.LastAttemptUnix+int64(st.IntervalSeconds)) {
		return nil
	}
	v, e := c.current()
	if e != nil {
		return e
	}
	if st.Phase == "ACTIVE" {
		// A local write failed after an exchange. No assertion about delivery
		// is safe. Do not start another exchange until the failure is recorded.
		v.Status.Phase, v.Status.ErrorCode = "FAILED", "UNAVAILABLE"
		return c.save(v)
	}
	_, e = c.attempt(ctx, v, v.Actor)
	return e
}

func (c *reportPull) run(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	delay := time.NewTimer(0)
	defer delay.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-delay.C:
			// A local persistence failure suspends collection until state is
			// readable again. It must not take unrelated management APIs down.
			if e := c.tick(ctx); e != nil {
				delay.Reset(30 * time.Second)
			} else {
				delay.Reset(time.Second)
			}
		}
	}
}
