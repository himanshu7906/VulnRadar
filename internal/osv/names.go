package osv

import (
	"regexp"
	"strings"

	"vulnradar/internal/config"
)

var pypiNameSeparators = regexp.MustCompile(`[-_.]+`)

// NormalizeName returns the canonical form of a package name, so lockfiles and
// advisories that spell it differently still match. Python names are compared as
// PEP 503 says: case-insensitive, with runs of "-", "_" and "." treated as "-"
// ("PyYAML" and "pyyaml", "zope.interface" and "zope-interface").
func NormalizeName(ecosystem, name string) string {
	if ecosystem == config.EcosystemPyPI {
		return pypiNameSeparators.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
	}
	return name
}
