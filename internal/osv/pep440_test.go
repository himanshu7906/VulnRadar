package osv

import (
	"testing"

	"vulnradar/internal/domain"
)

func TestPEP440Ordering(t *testing.T) {
	ordered := []string{"1.0.dev1", "1.0a1", "1.0a2.dev1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.10", "2!0.1"}
	for i := 0; i+1 < len(ordered); i++ {
		a, err := parsePEP440(ordered[i])
		if err != nil {
			t.Fatal(err)
		}
		b, err := parsePEP440(ordered[i+1])
		if err != nil {
			t.Fatal(err)
		}
		if comparePEP440(a, b) >= 0 {
			t.Errorf("%s should sort before %s", ordered[i], ordered[i+1])
		}
	}
	x, _ := parsePEP440("1.0")
	y, _ := parsePEP440("1.0.0")
	if comparePEP440(x, y) != 0 {
		t.Error("1.0 should equal 1.0.0")
	}
	if _, err := parsePEP440("not-a-version"); err == nil {
		t.Error("garbage should be rejected")
	}
}

func TestIsAffectedPyPI(t *testing.T) {
	a := domain.Affected{Ecosystem: "PyPI", Package: "django", Ranges: []domain.Range{{
		Type: "ECOSYSTEM", Events: []domain.RangeEvent{{Introduced: "4.2a1"}, {Fixed: "4.2.8"}},
	}}}
	cases := map[string]bool{"4.1.9": false, "4.2rc1": true, "4.2": true, "4.2.7": true, "4.2.8": false, "5.0": false}
	for v, want := range cases {
		if got, err := IsAffected(a, v); err != nil || got != want {
			t.Errorf("%s: got %v (%v), want %v", v, got, err, want)
		}
	}
	if f := FixedVersion(a, "4.2"); f != "4.2.8" {
		t.Errorf("fixed version %q", f)
	}
}

func TestNormalizeName(t *testing.T) {
	if got := NormalizeName("PyPI", "Zope_Interface"); got != "zope-interface" {
		t.Errorf("got %q", got)
	}
	if got := NormalizeName("npm", "Some_Pkg"); got != "Some_Pkg" {
		t.Errorf("npm names must be kept, got %q", got)
	}
}
