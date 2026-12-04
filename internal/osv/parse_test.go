package osv

import (
	"strings"
	"testing"
	"time"
)

const sampleOSV = `{
  "id": "GHSA-xxxx-yyyy-zzzz",
  "modified": "2026-11-01T10:00:00Z",
  "summary": "Prototype pollution in lodash",
  "details": "zipObjectDeep allows prototype pollution.",
  "aliases": ["CVE-2020-8203"],
  "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8203"}],
  "database_specific": {"severity": "HIGH"},
  "affected": [{
    "package": {"ecosystem": "npm", "name": "lodash"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]
  }]
}`

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("bad time %q: %v", s, err)
	}
	return v
}

func TestParse(t *testing.T) {
	adv, err := Parse([]byte(sampleOSV))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if adv.ID != "GHSA-xxxx-yyyy-zzzz" || adv.Severity != "HIGH" || adv.Withdrawn {
		t.Fatalf("unexpected header fields: %+v", adv)
	}
	if len(adv.Affected) != 1 || adv.Affected[0].Package != "lodash" {
		t.Fatalf("unexpected affected: %+v", adv.Affected)
	}
	ev := adv.Affected[0].Ranges[0].Events
	if ev[0].Introduced != "0" || ev[1].Fixed != "4.17.19" {
		t.Fatalf("unexpected events: %+v", ev)
	}
	if len(adv.References) != 1 {
		t.Fatalf("references not parsed: %+v", adv.References)
	}
	if pkgs := Packages(adv); len(pkgs) != 1 || pkgs[0].Name != "lodash" {
		t.Fatalf("Packages() = %+v", pkgs)
	}
}

func TestCompactKeepsFieldsAndShrinks(t *testing.T) {
	bloated := `{"id":"MAL-1","modified":"2026-11-01T00:00:00Z","summary":"Malicious code in evil-pkg",
	  "details":"` + strings.Repeat("generic malware boilerplate ", 100) + `",
	  "database_specific":{"malicious-packages-origins":[{"source":"ghsa","sha256":"` + strings.Repeat("a", 2000) + `"}]},
	  "affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"versions":["1.0.0"],
	    "database_specific":{"cwes":["CWE-506"]}}]}`
	rec, err := Compact([]byte(bloated))
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if len(rec.Raw) >= len(bloated)/2 {
		t.Fatalf("compact record not smaller: %d vs %d bytes", len(rec.Raw), len(bloated))
	}
	adv, err := Parse(rec.Raw)
	if err != nil {
		t.Fatalf("compact output must still parse: %v", err)
	}
	if adv.ID != "MAL-1" || rec.ID != "MAL-1" || adv.Affected[0].Versions[0] != "1.0.0" || len(rec.Packages) != 1 {
		t.Fatalf("fields lost: %+v %+v", adv, rec)
	}
	if adv.Details != "" || adv.Summary == "" {
		t.Fatalf("malware details should be dropped, summary kept: %+v", adv)
	}
}

func TestCompactCapsDetails(t *testing.T) {
	long := strings.Repeat("é", 10000)
	rec, err := Compact([]byte(`{"id":"GHSA-1","modified":"2026-11-01T00:00:00Z","details":"` + long + `"}`))
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	adv, err := Parse(rec.Raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if n := len([]rune(adv.Details)); n == 0 || n > 4000 {
		t.Fatalf("details should be capped to <= 4000 runes, got %d", n)
	}
}

func TestParseRejectsMissingID(t *testing.T) {
	if _, err := Parse([]byte(`{"summary": "x"}`)); err == nil {
		t.Fatal("expected error for missing id")
	}
}

func TestParseModifiedIndex(t *testing.T) {
	csv := "2026-11-03T00:00:00Z,GHSA-c\n2026-11-02T00:00:00Z,GHSA-b\n2026-11-01T00:00:00Z,GHSA-a\n"
	ids, newest, err := ParseModifiedIndex([]byte(csv), mustTime(t, "2026-11-01T12:00:00Z"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ids) != 2 || ids[0] != "GHSA-c" || ids[1] != "GHSA-b" {
		t.Fatalf("ids = %v", ids)
	}
	if !newest.Equal(mustTime(t, "2026-11-03T00:00:00Z")) {
		t.Fatalf("newest = %v", newest)
	}
}
