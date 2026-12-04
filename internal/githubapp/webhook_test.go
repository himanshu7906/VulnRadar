package githubapp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func TestVerifySignature(t *testing.T) {
	secret := []byte("s3cret")
	body := []byte(`{"ok":true}`)
	if err := VerifySignature(secret, body, sign(secret, body)); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifySignature(secret, body, sign([]byte("wrong"), body)); err == nil {
		t.Fatal("invalid signature accepted")
	}
	if err := VerifySignature(secret, body, ""); err == nil {
		t.Fatal("missing signature accepted")
	}
	if err := VerifySignature(nil, body, sign(secret, body)); err == nil {
		t.Fatal("empty secret must be rejected")
	}
}

func TestPushEventLockfileChanged(t *testing.T) {
	isLock := func(p string) bool { return p == "package-lock.json" }
	p := PushEvent{Ref: "refs/heads/main"}
	p.Repository.DefaultBranch = "main"
	p.Commits = []PushCommit{{Modified: []string{"src/a.ts"}}, {Added: []string{"package-lock.json"}}}
	if !p.IsDefaultBranch() {
		t.Fatal("expected default branch")
	}
	if !p.LockfileChanged(isLock) {
		t.Fatal("expected lockfile change detected")
	}
	p.Commits = []PushCommit{{Modified: []string{"src/a.ts"}}}
	if p.LockfileChanged(isLock) {
		t.Fatal("no lockfile changed")
	}
	p.Ref = "refs/heads/feature"
	if p.IsDefaultBranch() {
		t.Fatal("feature branch is not default")
	}
}
