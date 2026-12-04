package osv

import (
	"testing"

	"vulnradar/internal/domain"
)

func semverAffected(events ...domain.RangeEvent) domain.Affected {
	return domain.Affected{Ecosystem: "npm", Package: "p", Ranges: []domain.Range{{Type: "SEMVER", Events: events}}}
}

func TestIsAffected(t *testing.T) {
	introFixed := semverAffected(domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "4.17.21"})
	lastAffected := semverAffected(domain.RangeEvent{Introduced: "1.2.0"}, domain.RangeEvent{LastAffected: "1.5.0"})
	twoRanges := semverAffected(
		domain.RangeEvent{Introduced: "1.0.0"}, domain.RangeEvent{Fixed: "1.0.5"},
		domain.RangeEvent{Introduced: "2.0.0"}, domain.RangeEvent{Fixed: "2.1.0"},
	)
	explicit := domain.Affected{Versions: []string{"0.9.9"}}

	cases := []struct {
		name    string
		aff     domain.Affected
		version string
		want    bool
	}{
		{"below fix", introFixed, "4.17.20", true},
		{"at fix", introFixed, "4.17.21", false},
		{"above fix", introFixed, "5.0.0", false},
		{"prerelease below fix", introFixed, "4.17.21-beta.1", true},
		{"v prefix", introFixed, "v4.0.0", true},
		{"before introduced", lastAffected, "1.1.9", false},
		{"at last_affected", lastAffected, "1.5.0", true},
		{"after last_affected", lastAffected, "1.5.1", false},
		{"gap between ranges", twoRanges, "1.5.0", false},
		{"second range", twoRanges, "2.0.3", true},
		{"explicit version list", explicit, "0.9.9", true},
		{"not in explicit list", explicit, "1.0.0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := IsAffected(tc.aff, tc.version)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("IsAffected(%q) = %v, want %v", tc.version, got, tc.want)
			}
		})
	}
}

func TestIsAffectedInvalidVersion(t *testing.T) {
	aff := semverAffected(domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "1.0.0"})
	if _, err := IsAffected(aff, "not-a-version"); err == nil {
		t.Fatal("expected error for invalid version")
	}
}

func TestFixedVersion(t *testing.T) {
	aff := semverAffected(
		domain.RangeEvent{Introduced: "0"}, domain.RangeEvent{Fixed: "1.0.5"},
		domain.RangeEvent{Introduced: "2.0.0"}, domain.RangeEvent{Fixed: "2.1.0"},
	)
	if got := FixedVersion(aff, "2.0.1"); got != "2.1.0" {
		t.Fatalf("FixedVersion = %q, want 2.1.0", got)
	}
	if got := FixedVersion(aff, "1.0.0"); got != "1.0.5" {
		t.Fatalf("FixedVersion = %q, want 1.0.5", got)
	}
}
