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

// IsAffected reports whether version falls inside the affected package's ranges or explicit versions.
func IsAffected(a domain.Affected, version string) (bool, error) {
	for _, listed := range a.Versions {
		if listed == version {
			return true, nil
		}
	}
	v, err := canonical(version)
	if err != nil {
		return false, err
	}
	for _, r := range a.Ranges {
		if r.Type != config.OSVRangeSemver && r.Type != config.OSVRangeEcosystem {
			continue // GIT ranges cannot be evaluated against package versions
		}
		hit, err := inRange(r, v)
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
	v, err := canonical(version)
	if err != nil {
		return ""
	}
	best, bestCanon := "", ""
	for _, r := range a.Ranges {
		for _, e := range r.Events {
			if e.Fixed == "" {
				continue
			}
			f, err := canonical(e.Fixed)
			if err != nil || semver.Compare(f, v) <= 0 {
				continue
			}
			if bestCanon == "" || semver.Compare(f, bestCanon) < 0 {
				best, bestCanon = e.Fixed, f
			}
		}
	}
	return best
}

type sortedEvent struct {
	event domain.RangeEvent
	ver   string // canonical; "" means introduced "0" (lowest)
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
func inRange(r domain.Range, v string) (bool, error) {
	events := make([]sortedEvent, 0, len(r.Events))
	for _, e := range r.Events {
		raw := eventVersion(e)
		if e.Introduced == config.OSVIntroducedZero {
			events = append(events, sortedEvent{event: e})
			continue
		}
		c, err := canonical(raw)
		if err != nil {
			return false, fmt.Errorf("range event: %w", err)
		}
		events = append(events, sortedEvent{event: e, ver: c})
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].ver == "" || events[j].ver == "" {
			return events[i].ver == "" && events[j].ver != ""
		}
		return semver.Compare(events[i].ver, events[j].ver) < 0
	})

	affected := false
	for _, se := range events {
		switch {
		case se.event.Introduced != "":
			if se.ver == "" || semver.Compare(v, se.ver) >= 0 {
				affected = true
			}
		case se.event.Fixed != "":
			if semver.Compare(v, se.ver) >= 0 {
				affected = false
			}
		case se.event.LastAffected != "":
			if semver.Compare(v, se.ver) > 0 {
				affected = false
			}
		}
	}
	return affected, nil
}
