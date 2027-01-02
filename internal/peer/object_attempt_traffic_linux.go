package peer

import (
	"io"
	"math"
	"net/http"
	"sync"
)

// ObjectTraffic counts application body reads within one meter's lifetime.
// Requests includes each ordinary object Do call and each GetBody replay that
// supplies bytes. Retries includes those replays and later Do attempts within
// the same request. RetryBodyBytes counts their entire reads, even when the
// preceding attempt stopped short. No object identity or payload is retained.
type ObjectTraffic struct {
	BodyBytes      int64 `json:"bodyBytes"`
	RetryBodyBytes int64 `json:"retryBodyBytes"`
	Requests       int64 `json:"requests"`
	Retries        int64 `json:"retries"`
	Incomplete     bool  `json:"incomplete"`
}

// ObjectTrafficMeter is ready at zero. Use a fresh meter for each transfer
// whose totals must be distinguishable. Do not copy it after first use.
type ObjectTrafficMeter struct {
	mu      sync.Mutex
	counts  ObjectTraffic
	pending int
}

// Snapshot does not wait for transport cleanup. A partially read body counts
// exactly what was read. A still-open body or a read racing Close can change
// the result later, so the snapshot remains incomplete until both settle.
func (m *ObjectTrafficMeter) Snapshot() ObjectTraffic {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.counts
	out.Incomplete = out.Incomplete || m.pending != 0
	return out
}

func (m *ObjectTrafficMeter) enter() {
	m.mu.Lock()
	m.pending++
	m.mu.Unlock()
}

func (m *ObjectTrafficMeter) leave() {
	m.mu.Lock()
	m.pending--
	m.mu.Unlock()
}

// All counter updates and replay classification share the snapshot lock.
func (m *ObjectTrafficMeter) add(total *int64, n int64) {
	if n > math.MaxInt64-*total {
		*total = math.MaxInt64
		m.counts.Incomplete = true
		return
	}
	*total += n
}

func (m *ObjectTrafficMeter) attemptLocked(retry bool) {
	m.add(&m.counts.Requests, 1)
	if retry {
		m.add(&m.counts.Retries, 1)
	}
}

func (m *ObjectTrafficMeter) bytesLocked(n int, retry bool) {
	m.add(&m.counts.BodyBytes, int64(n))
	if retry {
		m.add(&m.counts.RetryBodyBytes, int64(n))
	}
}

func (m *ObjectTrafficMeter) received(n int, retry bool) {
	m.mu.Lock()
	m.bytesLocked(n, retry)
	m.mu.Unlock()
}

// Wrap the already paced and observed body. Calling GetBody alone does not
// prove that the transport read any of the copy (for example on a redirect).
func (m *ObjectTrafficMeter) track(req *http.Request, retry bool) {
	m.mu.Lock()
	m.attemptLocked(retry)
	m.mu.Unlock()
	if req.Method != http.MethodPut || req.Body == nil || req.Body == http.NoBody {
		return
	}
	wrap := func(body io.ReadCloser, replay bool) io.ReadCloser {
		m.enter()
		return &trafficBody{ReadCloser: body, meter: m, retry: retry || replay, newReplay: replay}
	}
	req.Body = wrap(req.Body, false)
	if original := req.GetBody; original != nil {
		req.GetBody = func() (io.ReadCloser, error) {
			body, err := original()
			if err != nil {
				return body, err
			}
			return wrap(body, true), nil
		}
	}
}

type trafficBody struct {
	io.ReadCloser
	meter     *ObjectTrafficMeter
	retry     bool
	newReplay bool
	once      sync.Once
}

func (b *trafficBody) Read(p []byte) (int, error) {
	m := b.meter
	m.enter()
	n, err := b.ReadCloser.Read(p)
	m.mu.Lock()
	m.pending--
	if n > 0 {
		if b.newReplay {
			m.attemptLocked(true)
			b.newReplay = false
		}
		m.bytesLocked(n, b.retry)
	}
	m.mu.Unlock()
	return n, err
}

func (b *trafficBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.meter.leave)
	return err
}
