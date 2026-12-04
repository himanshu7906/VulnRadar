package notify

import (
	"bufio"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"testing"

	"vulnradar/internal/domain"
)

func sampleFindings() []domain.Finding {
	return []domain.Finding{
		{
			RepoFullName: "acme/api", AdvisoryID: "GHSA-low", Summary: "Minor issue", Severity: "LOW",
			Package: "qs", Version: "6.5.0", Verdict: domain.VerdictAffected, Reason: "imported", FixVersion: "6.10.3",
			Evidence: []domain.Evidence{{Path: "src/q.js", Line: 3, Snippet: "require('qs')"}},
		},
		{
			RepoFullName: "acme/api", AdvisoryID: "GHSA-crit", Summary: "RCE via <script>", Severity: "CRITICAL",
			Package: "lodash", Version: "4.17.15", Verdict: domain.VerdictAffected, Reason: "merge() called", FixVersion: "4.17.21",
			Evidence:  []domain.Evidence{{Path: "src/util.js", Line: 12, Snippet: "merge(a, b)"}},
			Sources:   []string{"https://osv.dev/vulnerability/GHSA-crit"},
			CommitSHA: "abc123",
		},
	}
}

func readParts(t *testing.T, raw []byte) (subject string, text, html string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}
	subject, err = new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(quotedprintable.NewReader(p))
		if strings.HasPrefix(p.Header.Get("Content-Type"), "text/html") {
			html = string(body)
		} else {
			text = string(body)
		}
	}
	return subject, text, html
}

func TestEmailMessage(t *testing.T) {
	e := Email{From: "radar@acme.dev", To: []string{"admin@acme.dev"}, DashboardURL: "http://localhost:8080"}
	raw, err := e.message(sampleFindings())
	if err != nil {
		t.Fatal(err)
	}
	subject, text, html := readParts(t, raw)
	if subject != "[VulnRadar] acme/api: 2 new vulnerabilities in your code (1 critical)" {
		t.Errorf("subject = %q", subject)
	}
	for _, want := range []string{"lodash@4.17.15", "src/util.js:12", "4.17.21", "https://osv.dev/vulnerability/GHSA-crit"} {
		if !strings.Contains(text, want) || !strings.Contains(html, want) {
			t.Errorf("email missing %q", want)
		}
	}
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Error("advisory text must be HTML-escaped")
	}
	if !strings.Contains(html, "https://github.com/acme/api/blob/abc123/src/util.js#L12") {
		t.Error("missing link to the code line")
	}
	if strings.Index(html, "lodash") > strings.Index(html, "qs@") {
		t.Error("critical findings must come first")
	}
}

// fakeSMTP accepts one message without auth and returns what it received.
func fakeSMTP(t *testing.T) (port int, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
		say("220 fake")
		var data strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				say("250 fake")
			case strings.HasPrefix(cmd, "DATA"):
				say("354 go")
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					data.WriteString(l)
				}
				say("250 queued")
			case strings.HasPrefix(cmd, "QUIT"):
				say("221 bye")
				got <- data.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestEmailSendsOverSMTP(t *testing.T) {
	port, got := fakeSMTP(t)
	e := Email{Host: "127.0.0.1", Port: port, From: "radar@acme.dev", To: []string{"admin@acme.dev"}}
	if err := e.Notify(context.Background(), sampleFindings()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if body := <-got; !strings.Contains(body, "Subject:") {
		t.Fatalf("server got no message: %q", body)
	}
}

func TestEmailSendTest(t *testing.T) {
	port, got := fakeSMTP(t)
	e := Email{Host: "127.0.0.1", Port: port, From: "radar@acme.dev", To: []string{"a@acme.dev"}}
	if err := e.SendTest(context.Background()); err != nil {
		t.Fatalf("send test: %v", err)
	}
	if body := <-got; !strings.Contains(body, "Test") {
		t.Fatalf("unexpected test email: %q", body)
	}
}

func TestEmailFailsOnUnreachableServer(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	e := Email{Host: "127.0.0.1", Port: port, From: "a@b.c", To: []string{"d@e.f"}}
	if err := e.Notify(context.Background(), sampleFindings()); err == nil {
		t.Fatal("expected an error for a closed port " + strconv.Itoa(port))
	}
}
