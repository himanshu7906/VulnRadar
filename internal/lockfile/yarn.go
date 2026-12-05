package lockfile

import (
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// Yarn parses yarn.lock, both Yarn 1 ("classic") and Yarn 2+ ("Berry").
//
// Classic entries look like:
//
//	lodash@^4.17.15, lodash@^4.17.20:
//	  version "4.17.21"
//
// Berry entries are YAML and name the resolved package:
//
//	"lodash@npm:^4.17.21":
//	  version: 4.17.21
//	  resolution: "lodash@npm:4.17.21"
type Yarn struct{}

// Ecosystem implements Parser.
func (Yarn) Ecosystem() string { return config.EcosystemNPM }

// Files implements Parser.
func (Yarn) Files() []string { return config.YarnLockfiles }

// yarnLocalProtocols are dependencies that are not downloaded from a registry.
var yarnLocalProtocols = []string{"workspace:", "file:", "link:", "portal:", "exec:"}

type yarnEntry struct {
	key, version, resolution string
}

// Parse implements Parser. Unknown lines are skipped, so a damaged file yields
// fewer dependencies rather than an error.
func (Yarn) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	var deps []domain.Dependency
	var cur yarnEntry
	flush := func() {
		if name, version, ok := cur.resolve(); ok {
			deps = append(deps, domain.Dependency{
				Ecosystem: config.EcosystemNPM, Name: name, Version: version, Lockfile: filePath,
			})
		}
		cur = yarnEntry{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' { // a new top-level entry
			flush()
			cur.key = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		if indent(line) != 2 {
			continue // nested blocks such as dependencies:
		}
		field := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(field, "version:"):
			cur.version = unquote(strings.TrimSpace(strings.TrimPrefix(field, "version:")))
		case strings.HasPrefix(field, "version "):
			cur.version = unquote(strings.TrimSpace(strings.TrimPrefix(field, "version ")))
		case strings.HasPrefix(field, "resolution:"):
			cur.resolution = unquote(strings.TrimSpace(strings.TrimPrefix(field, "resolution:")))
		}
	}
	flush()
	return dedupe(deps), nil
}

// resolve returns the real package name and installed version of an entry.
func (e yarnEntry) resolve() (string, string, bool) {
	if e.key == "" || e.key == "__metadata" || !looksLikeVersion(e.version) {
		return "", "", false
	}
	if e.resolution != "" { // Berry
		name, ref, ok := splitPackageSpec(e.resolution)
		if !ok || !(strings.HasPrefix(ref, "npm:") || strings.HasPrefix(ref, "patch:")) {
			return "", "", false
		}
		return name, e.version, true
	}
	// Classic: every spec in the key resolves to the same package; use the first.
	spec := unquote(strings.TrimSpace(strings.Split(e.key, ",")[0]))
	name, rng, ok := splitPackageSpec(spec)
	if !ok {
		return "", "", false
	}
	for _, p := range yarnLocalProtocols {
		if strings.HasPrefix(rng, p) {
			return "", "", false
		}
	}
	if alias, found := strings.CutPrefix(rng, "npm:"); found { // "alias@npm:real@^1.0.0"
		if real, _, ok := splitPackageSpec(alias); ok {
			name = real
		} else {
			name = alias
		}
	}
	return name, e.version, true
}

// splitPackageSpec splits "name@rest" where name may be scoped ("@scope/name@rest").
func splitPackageSpec(spec string) (name, rest string, ok bool) {
	if len(spec) < 2 {
		return "", "", false
	}
	i := strings.Index(spec[1:], "@")
	if i < 0 {
		return "", "", false
	}
	return spec[:i+1], spec[i+2:], true
}

// looksLikeVersion accepts registry versions such as 4.17.21 or 1.0.0-beta.1.
func looksLikeVersion(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9' && !strings.ContainsAny(v, ":/ ")
}

func indent(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}
