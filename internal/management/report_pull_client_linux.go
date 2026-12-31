package management

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

const ReportPullRequestFormat = "outpost-report-pull-request-1"

type ReportPullRequest struct {
	Format             string `json:"format"`
	Tenant             string `json:"tenant"`
	Node               string `json:"node"`
	Domain             string `json:"domain"`
	EnrollmentRevision uint64 `json:"enrollmentRevision"`
}

// CollectReport runs one pull from a locally configured receiver. The collector
// uses its own client certificate. The enrolled receiver must authenticate both
// the TLS connection and the signed report before it can act as publisher.
func (r *Registry) CollectReport(ctx context.Context, c *ReportClient, tenant, node, domain string) (Receipt, error) {
	if c == nil || c.client == nil || c.target != node || c.node == node || !storage.ID(tenant) || !storage.ID(node) || !storage.ID(domain) {
		return Receipt{}, ErrDenied
	}
	var enrollment Enrollment
	err := r.store.WithLock(ctx, func() error {
		if err := r.check(ctx); err != nil {
			return err
		}
		s, err := r.load()
		if err != nil {
			return err
		}
		raw, ok := s.Enrollments[node]
		if !ok {
			return ErrDenied
		}
		enrollment, err = VerifyEnrollment(raw, r.owner)
		if err != nil {
			return err
		}
		admission, ok := enrollment.Domain(domain)
		if !ok || enrollment.Node != node || enrollment.Tenant != tenant || !enrollment.Active(time.Now()) || !reportDomainCurrent(s, tenant, admission) {
			return ErrDenied
		}
		return nil
	})
	if err != nil {
		return Receipt{}, err
	}

	path := "/v1/" + domain + "/management-report"
	body, err := json.Marshal(ReportPullRequest{
		Format: ReportPullRequestFormat, Tenant: tenant, Node: node, Domain: domain, EnrollmentRevision: enrollment.Revision,
	})
	if err != nil {
		return Receipt{}, err
	}
	raw, err := c.reportExchange(ctx, http.MethodPost, path, body)
	if err != nil {
		return Receipt{}, err
	}
	report, err := VerifyReport(raw, enrollment, time.Now())
	if err != nil {
		return Receipt{}, err
	}
	if report.Domain != domain || report.Node != c.target {
		return Receipt{}, ErrDenied
	}
	// Recheck current enrollment and domain authority under the publication
	// lock. On lost acknowledgement the same bytes yield the same receipt.
	receipt, err := r.PublishReport(ctx, c.target, tenant, node, raw)
	if err != nil {
		return Receipt{}, err
	}
	ack, err := json.Marshal(receipt)
	if err != nil {
		return Receipt{}, err
	}
	if _, err := c.reportExchange(ctx, http.MethodPut, path+"/receipt", ack); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

func (c *ReportClient) reportExchange(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalid
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Outpost-Request", "1")
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrDenied) {
			return nil, ErrDenied
		}
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	s := res.TLS
	if s == nil || s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || peer.Identity(s.PeerCertificates[0]) != c.target || !time.Now().Before(s.PeerCertificates[0].NotAfter) {
		return nil, ErrDenied
	}
	switch res.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		return nil, ErrInvalid
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrDenied
	case http.StatusConflict:
		return nil, ErrConflict
	case http.StatusTooManyRequests:
		return nil, ErrCapacity
	case http.StatusOK, http.StatusNoContent:
	default:
		return nil, ErrUnavailable
	}
	if len(res.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrInvalid
	}
	if method == http.MethodPut {
		if res.StatusCode != http.StatusNoContent || res.ContentLength > 0 {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Type")) != 1 || err != nil || media != "application/json" || res.ContentLength > MaxReport {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, MaxReport+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	if len(raw) == 0 || len(raw) > MaxReport {
		return nil, ErrInvalid
	}
	return raw, nil
}
