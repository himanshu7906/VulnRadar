package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

//go:embed templates/email.html
var emailFS embed.FS

var emailTemplate = template.Must(template.New("email.html").Funcs(template.FuncMap{
	"severity": domain.NormalizeSeverity,
	"codeURL":  func(f domain.Finding, e domain.Evidence) string { return f.CodeURL(e) },
}).ParseFS(emailFS, "templates/email.html"))

// Email sends one alert email per repo check through an SMTP server
// (Gmail, Outlook, SendGrid, Amazon SES, … all offer SMTP).
type Email struct {
	Host         string
	Port         int
	Username     string
	Password     string
	From         string
	To           []string
	DashboardURL string
}

// Notify implements Notifier.
func (e Email) Notify(ctx context.Context, findings []domain.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	msg, err := e.message(findings)
	if err != nil {
		return err
	}
	return e.send(ctx, msg)
}

// SendTest sends a short email so the admin can check the SMTP settings.
func (e Email) SendTest(ctx context.Context) error {
	text := "VulnRadar can send you email. You will get an alert like this whenever a new vulnerability affects your code."
	html := "<p>" + template.HTMLEscapeString(text) + "</p>"
	msg, err := e.build("[VulnRadar] Test email", text, html)
	if err != nil {
		return err
	}
	return e.send(ctx, msg)
}

func (e Email) message(findings []domain.Finding) ([]byte, error) {
	sorted := SortBySeverity(findings)
	repo := sorted[0].RepoFullName

	var text strings.Builder
	fmt.Fprintf(&text, "%s in %s.\n\n", countPhrase(len(sorted)), repo)
	for _, f := range sorted {
		text.WriteString(FormatText(f, ""))
		text.WriteString("\n")
	}
	if e.DashboardURL != "" {
		fmt.Fprintf(&text, "Full report: %s\n", e.DashboardURL)
	}

	var html bytes.Buffer
	data := struct {
		Repo, Headline, DashboardURL string
		Findings                     []domain.Finding
	}{repo, countPhrase(len(sorted)), e.DashboardURL, sorted}
	if err := emailTemplate.Execute(&html, data); err != nil {
		return nil, fmt.Errorf("render alert email: %w", err)
	}
	return e.build(subject(repo, sorted), text.String(), html.String())
}

func countPhrase(n int) string {
	if n == 1 {
		return "1 new vulnerability affects your code"
	}
	return fmt.Sprintf("%d new vulnerabilities affect your code", n)
}

func subject(repo string, findings []domain.Finding) string {
	noun := "vulnerability"
	if len(findings) != 1 {
		noun = "vulnerabilities"
	}
	s := fmt.Sprintf("[VulnRadar] %s: %d new %s in your code", repo, len(findings), noun)
	var worst []string
	for _, level := range []string{domain.SeverityCritical, domain.SeverityHigh} {
		n := 0
		for _, f := range findings {
			if domain.NormalizeSeverity(f.Severity) == level {
				n++
			}
		}
		if n > 0 {
			worst = append(worst, fmt.Sprintf("%d %s", n, strings.ToLower(level)))
		}
	}
	if len(worst) > 0 {
		s += " (" + strings.Join(worst, ", ") + ")"
	}
	return s
}

// build assembles a multipart/alternative message (plain text + HTML).
func (e Email) build(subj, text, html string) ([]byte, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	headers := []string{
		"From: " + headerSafe(e.From),
		"To: " + headerSafe(strings.Join(e.To, ", ")),
		"Subject: " + mime.QEncoding.Encode("utf-8", headerSafe(subj)),
		"Date: " + time.Now().Format(time.RFC1123Z),
		"Message-ID: " + messageID(e.From),
		"MIME-Version: 1.0",
		`Content-Type: multipart/alternative; boundary="` + mw.Boundary() + `"`,
	}
	buf.WriteString(strings.Join(headers, "\r\n") + "\r\n\r\n")
	for _, part := range []struct{ ctype, body string }{{"text/plain", text}, {"text/html", html}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.ctype + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, fmt.Errorf("build email part: %w", err)
		}
		qp := quotedprintable.NewWriter(w)
		if _, err := qp.Write([]byte(part.body)); err != nil {
			return nil, fmt.Errorf("encode email part: %w", err)
		}
		if err := qp.Close(); err != nil {
			return nil, fmt.Errorf("encode email part: %w", err)
		}
	}
	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("finish email: %w", err)
	}
	return buf.Bytes(), nil
}

// headerSafe strips CR/LF so values cannot inject extra headers.
func headerSafe(s string) string {
	return strings.NewReplacer("\r", "", "\n", " ").Replace(s)
}

func messageID(from string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	domainPart := "vulnradar.local"
	if at := strings.LastIndex(from, "@"); at >= 0 {
		domainPart = strings.Trim(from[at+1:], "> ")
	}
	return "<" + hex.EncodeToString(b) + "@" + headerSafe(domainPart) + ">"
}

// send delivers msg. Port 465 uses TLS from the start; other ports upgrade with STARTTLS when offered.
func (e Email) send(ctx context.Context, msg []byte) (err error) {
	if e.Host == "" || len(e.To) == 0 {
		return errors.New("email: SMTP host and recipients are required")
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	dialer := &net.Dialer{Timeout: config.SMTPTimeout}
	tlsConfig := &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	implicitTLS := e.Port == config.SMTPImplicitTLSPort

	var conn net.Conn
	if implicitTLS {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("email: connect to %s: %w", addr, err)
	}
	deadline := time.Now().Add(config.SMTPTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return fmt.Errorf("email: set deadline: %w", err)
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("email: smtp handshake: %w", err)
	}
	defer c.Close()

	if !implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsConfig); err != nil {
				return fmt.Errorf("email: starttls: %w", err)
			}
		}
	}
	if e.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Username, e.Password, e.Host)); err != nil {
			return fmt.Errorf("email: login as %s failed: %w", e.Username, err)
		}
	}
	if err := c.Mail(e.From); err != nil {
		return fmt.Errorf("email: sender %s rejected: %w", e.From, err)
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("email: recipient %s rejected: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("email: start data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("email: write message: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("email: server rejected message: %w", err)
	}
	return c.Quit()
}
