package httpx

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"vulnradar/internal/config"
)

func TestNewClientAllowsSlowTLS(t *testing.T) {
	c := NewClient(time.Minute)
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.Transport)
	}
	if tr.TLSHandshakeTimeout != config.TLSHandshakeTimeout || c.Timeout != time.Minute {
		t.Fatalf("tls=%v timeout=%v", tr.TLSHandshakeTimeout, c.Timeout)
	}
	if tr.Proxy == nil {
		t.Error("system proxy settings must still be used")
	}
}

func TestStallReaderPassesData(t *testing.T) {
	r := NewStallReader(bytes.NewReader([]byte("hello")), time.Second, nil)
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestStallReaderAbortsWhenNoData(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	canceled := make(chan struct{})
	r := NewStallReader(pr, 50*time.Millisecond, func() {
		close(canceled)
		pw.CloseWithError(errors.New("context canceled")) // what canceling the request does to its body
	})
	defer r.Close()
	_, err := io.ReadAll(r)
	if !errors.Is(err, ErrStalled) {
		t.Fatalf("want ErrStalled, got %v", err)
	}
	select {
	case <-canceled:
	default:
		t.Fatal("the request must be canceled")
	}
}

func TestStallReaderReportsProgress(t *testing.T) {
	var seen []int64
	r := NewStallReader(bytes.NewReader(make([]byte, 10)), time.Second, nil)
	r.OnProgress(4, func(n int64) { seen = append(seen, n) })
	buf := make([]byte, 3)
	for {
		if _, err := r.Read(buf); err != nil {
			break
		}
	}
	if len(seen) != 2 || seen[0] < 4 || seen[1] < 8 {
		t.Fatalf("progress %v", seen)
	}
}
