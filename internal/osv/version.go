// Package osv parses OSV advisories, evaluates affected ranges and syncs the OSV database.
package osv

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/mod/semver"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// ErrInvalidVersion is returned when a version is not valid semver.
var ErrInvalidVersion = errors.New("invalid semver version")

// canonical converts "1.2.3" / "v1.2.3" / "=1.2.3" into Go semver form ("v1.2.3").
func canonical(v string) (string, error) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "="))
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return "", fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	return v, nil
}

// versionScheme compares versions of one ecosystem.
type versionScheme interface {
	check(v string) error
	compare(a, b string) int // both must have passed check
}

// semverScheme covers npm and Go (Go module versions are semver with a "v").
type semverScheme struct{}

func (semverScheme) check(v string) error {
	_, err := canonical(v)
	return err
}

func (semverScheme) compare(a, b string) int {
	ca, _ := canonical(a)
	cb, _ := canonical(b)
	return semver.Compare(ca, cb)
}

// pep440Scheme covers Python (PyPI).
type pep440Scheme struct{}

func (pep440Scheme) check(v string) error {
	_, err := parsePEP440(v)
	return err
}

func (pep440Scheme) compare(a, b string) int {
	pa, _ := parsePEP440(a)
	pb, _ := parsePEP440(b)
	return comparePEP440(pa, pb)
}

func schemeFor(ecosystem string) versionScheme {
	if ecosystem == config.EcosystemPyPI {
		return pep440Scheme{}
	}
	return semverScheme{}
}

// IsAffected reports whether version falls inside the affected package's ranges or explicit versions.
func IsAffected(a domain.Affected, version string) (bool, error) {
	s := schemeFor(a.Ecosystem)
	for _, listed := range a.Versions {
		if listed == version {
			return true, nil
		}
	}
	if err := s.check(version); err != nil {
		return false, err
	}
	for _, listed := range a.Versions {
		if s.check(listed) == nil && s.compare(listed, version) == 0 {
			return true, nil // "1.0" listed, "1.0.0" installed
		}
	}
	for _, r := range a.Ranges {
		if r.Type != config.OSVRangeSemver && r.Type != config.OSVRangeEcosystem {
			continue // GIT ranges cannot be evaluated against package versions
		}
		hit, err := inRange(s, r, version)
		if err != nil {
			return false, err
		}
		if hit {
			return true, nil
		}
	}
	return false, nil
}

// FixedVersion returns the smallest fixed version above version, or "" if none is known.
func FixedVersion(a domain.Affected, version string) string {
	s := schemeFor(a.Ecosystem)
	if s.check(version) != nil {
		return ""
	}
	best := ""
	for _, r := range a.Ranges {
		for _, e := range r.Events {
			if e.Fixed == "" || s.check(e.Fixed) != nil || s.compare(e.Fixed, version) <= 0 {
				continue
			}
			if best == "" || s.compare(e.Fixed, best) < 0 {
				best = e.Fixed
			}
		}
	}
	return best
}

type sortedEvent struct {
	event domain.RangeEvent
	ver   string // "" means introduced "0" (lowest)
}

func eventVersion(e domain.RangeEvent) string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	default:
		return e.LastAffected
	}
}

// inRange applies OSV range semantics: walk events in ascending order and toggle affected state.
func inRange(s versionScheme, r domain.Range, v string) (bool, error) {
	events := make([]sortedEvent, 0, len(r.Events))
	for _, e := range r.Events {
		if e.Introduced == config.OSVIntroducedZero {
			events = append(events, sortedEvent{event: e})
			continue
		}
		raw := eventVersion(e)
		if err := s.check(raw); err != nil {
			return false, fmt.Errorf("range event: %w", err)
		}
		events = append(events, sortedEvent{event: e, ver: raw})
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].ver == "" || events[j].ver == "" {
			return events[i].ver == "" && events[j].ver != ""
		}
		return s.compare(events[i].ver, events[j].ver) < 0
	})

	affected := false
	for _, se := range events {
		switch {
		case se.event.Introduced != "":
			if se.ver == "" || s.compare(v, se.ver) >= 0 {
				affected = true
			}
		case se.event.Fixed != "":
			if s.compare(v, se.ver) >= 0 {
				affected = false
			}
		case se.event.LastAffected != "":
			if s.compare(v, se.ver) > 0 {
				affected = false
			}
		}
	}
	return affected, nil
}

// Compare orders two versions of an ecosystem (-1, 0, +1).
func Compare(ecosystem, a, b string) (int, error) {
	s := schemeFor(ecosystem)
	if err := s.check(a); err != nil {
		return 0, err
	}
	if err := s.check(b); err != nil {
		return 0, err
	}
	return s.compare(a, b), nil
}
