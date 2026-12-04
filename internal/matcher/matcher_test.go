package matcher

import (
	"testing"

	"vulnradar/internal/domain"
)

func adv(id, pkg, fixed string) domain.Advisory {
	return domain.Advisory{ID: id, Affected: []domain.Affected{{
		Ecosystem: "npm", Package: pkg,
		Ranges: []domain.Range{{Type: "SEMVER", Events: []domain.RangeEvent{{Introduced: "0"}, {Fixed: fixed}}}},
	}}}
}

func TestMatch(t *testing.T) {
	deps := []domain.Dependency{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"},
		{Ecosystem: "npm", Name: "express", Version: "4.19.0"},
		{Ecosystem: "npm", Name: "weird", Version: "latest"},
	}
	withdrawn := adv("GHSA-old", "lodash", "9.0.0")
	withdrawn.Withdrawn = true
	advisories := []domain.Advisory{
		adv("GHSA-1", "lodash", "4.17.19"),
		adv("GHSA-2", "express", "4.18.0"),
		adv("GHSA-3", "weird", "1.0.0"),
		withdrawn,
	}
	matches, warnings := Match(deps, advisories)
	if len(matches) != 1 {
		t.Fatalf("want 1 match, got %d: %+v", len(matches), matches)
	}
	m := matches[0]
	if m.Advisory.ID != "GHSA-1" || m.Dependency.Name != "lodash" || m.FixedVersion != "4.17.19" {
		t.Fatalf("unexpected match: %+v", m)
	}
	if len(warnings) != 1 {
		t.Fatalf("want 1 warning for invalid version, got %v", warnings)
	}
}

func TestMatchIgnoresOtherEcosystem(t *testing.T) {
	deps := []domain.Dependency{{Ecosystem: "PyPI", Name: "lodash", Version: "1.0.0"}}
	matches, _ := Match(deps, []domain.Advisory{adv("GHSA-1", "lodash", "4.17.19")})
	if len(matches) != 0 {
		t.Fatalf("want no match across ecosystems, got %+v", matches)
	}
}
