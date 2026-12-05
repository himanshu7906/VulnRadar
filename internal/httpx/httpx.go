// Package httpx holds HTTP helpers tuned for slow or flaky connections.
package httpx

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"vulnradar/internal/config"
)

// ErrStalled is returned when a download stops sending data for too long.
var ErrStalled = errors.New("download stalled: no data received")

// NewClient returns a client with the given overall timeout and a TLS handshake
// limit that tolerates slow networks (Go's default of 10 s fails on them).
func NewClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSHandshakeTimeout = config.TLSHandshakeTimeout
	return &http.Client{Timeout: timeout, Transport: tr}
}

// StallReader wraps a response body and calls cancel when no data arrives for
// the stall period, so a hung download fails fast instead of hanging for its full
// timeout. Reads then return ErrStalled.
type StallReader struct {
	r       io.Reader
	stall   time.Duration
	timer   *time.Timer
	stalled atomic.Bool
	once    sync.Once

	read     int64
	every    int64
	nextMark int64
	progress func(total int64)
}

// NewStallReader starts the stall timer; call Close when done reading.
func NewStallReader(r io.Reader, stall time.Duration, cancel func()) *StallReader {
	s := &StallReader{r: r, stall: stall}
	s.timer = time.AfterFunc(stall, func() {
		s.stalled.Store(true)
		if cancel != nil {
			cancel()
		}
	})
	return s
}

// OnProgress calls fn each time another `every` bytes have been read.
func (s *StallReader) OnProgress(every int64, fn func(total int64)) {
	s.every, s.nextMark, s.progress = every, every, fn
}

func (s *StallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.timer.Reset(s.stall)
		s.read += int64(n)
		for s.progress != nil && s.read >= s.nextMark {
			s.progress(s.read)
			s.nextMark += s.every
		}
	}
	if err != nil && err != io.EOF && s.stalled.Load() {
		return n, fmt.Errorf("%w for %s", ErrStalled, s.stall)
	}
	return n, err
}

// Close stops the stall timer.
func (s *StallReader) Close() error {
	s.once.Do(func() { s.timer.Stop() })
	return nil
}
