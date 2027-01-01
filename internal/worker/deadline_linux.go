package worker

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

// Keep the view and other domains alive when a shorter signed window ends.
// Re-check the window on entry even when a caller has an earlier deadline.
func domainContext(ctx context.Context, c control.Config, domain string) (context.Context, context.CancelFunc) {
	until := c.DomainDeadlineUnix(domain)
	if until == 0 || time.Now().Unix() < c.NotBefore {
		closed, cancel := context.WithCancel(ctx)
		cancel()
		return closed, cancel
	}
	return context.WithDeadline(ctx, time.Unix(until, 0))
}

type requestBody struct {
	io.ReadCloser
	read int64
	eof  bool
}

func (b *requestBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	b.read += int64(n)
	if e == io.EOF {
		b.eof = true
	}
	return n, e
}

// Admit only a new request for this exact signed view. The admission point
// is serialized with config-apply, never with the network or object I/O.
// In-flight requests retain the existing view cancellation and deadline.
func (v *view) admitRequest(ctx context.Context, domain string) error {
	check := v.policyAdmissions[domain]
	if check == nil {
		return control.ErrInactive
	}
	return check(ctx, func(context.Context) error { return v.ctx.Err() })
}

// A canceled context does not interrupt a server body read or response write.
// Bound the connection deadlines and join cancellation before normal reset.
func (w *Worker) requestContext(out http.ResponseWriter, r *http.Request, v *view, domain string) (context.Context, func(), error) {
	deadline := time.Now().Add(time.Duration(v.cfg.Limits.AttemptMillis) * time.Millisecond)
	leaf, e := x509.ParseCertificate(w.cert.Certificate[0])
	if e != nil {
		return nil, nil, e
	}
	for _, expires := range []time.Time{leaf.NotAfter, r.TLS.PeerCertificates[0].NotAfter, time.Unix(v.cfg.DomainDeadlineUnix(domain), 0)} {
		if expires.Before(deadline) {
			deadline = expires
		}
	}
	base, cancelBase := context.WithCancel(r.Context())
	stopView := context.AfterFunc(v.ctx, cancelBase)
	rc := http.NewResponseController(out)
	if e = rc.SetReadDeadline(deadline); e != nil {
		stopView()
		cancelBase()
		return nil, nil, e
	}
	if e = rc.SetWriteDeadline(deadline); e != nil {
		_ = rc.SetReadDeadline(time.Time{})
		stopView()
		cancelBase()
		return nil, nil, e
	}
	ctx, cancel := context.WithDeadline(base, deadline)
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); _ = rc.SetReadDeadline(time.Now()); _ = rc.SetWriteDeadline(time.Now()) })
	body := &requestBody{ReadCloser: r.Body}
	r.Body = body
	cleanup := func() {
		if v.ctx.Err() != nil || r.Context().Err() != nil {
			cancelBase()
		}
		if !stop() {
			<-done
		}
		active := ctx.Err() == nil && base.Err() == nil && time.Now().Before(deadline)
		cancel()
		stopView()
		cancelBase()
		if active {
			_ = rc.SetWriteDeadline(time.Time{})
			if r.ContentLength == 0 || body.eof || r.ContentLength > 0 && body.read >= r.ContentLength {
				_ = rc.SetReadDeadline(time.Time{})
			} else {
				// Do not let net/http drain a refused, unfinished body indefinitely.
				r.Close = true
				_ = rc.SetReadDeadline(time.Now())
			}
		}
	}
	if err := v.admitRequest(ctx, domain); err != nil {
		cleanup()
		return nil, nil, err
	}
	return ctx, cleanup, nil
}
