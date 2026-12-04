// Package matcher finds installed dependency versions that fall inside advisory ranges.
package matcher

import (
	"fmt"

	"vulnradar/internal/domain"
	"vulnradar/internal/osv"
)

// Match returns every (advisory, dependency) pair where the installed version is affected.
// Versions that cannot be evaluated are reported as warnings instead of failing the batch.
func Match(deps []domain.Dependency, advisories []domain.Advisory) ([]domain.Match, []error) {
	byPkg := make(map[string][]domain.Dependency, len(deps))
	for _, d := range deps {
		key := d.Ecosystem + "|" + d.Name
		byPkg[key] = append(byPkg[key], d)
	}

	var matches []domain.Match
	var warnings []error
	for _, adv := range advisories {
		if adv.Withdrawn {
			continue
		}
		for _, aff := range adv.Affected {
			for _, dep := range byPkg[aff.Ecosystem+"|"+aff.Package] {
				hit, err := osv.IsAffected(aff, dep.Version)
				if err != nil {
					warnings = append(warnings, fmt.Errorf("%s %s@%s: %w", adv.ID, dep.Name, dep.Version, err))
					continue
				}
				if hit {
					matches = append(matches, domain.Match{
						Advisory:     adv,
						Dependency:   dep,
						FixedVersion: osv.FixedVersion(aff, dep.Version),
					})
				}
			}
		}
	}
	return matches, warnings
}
