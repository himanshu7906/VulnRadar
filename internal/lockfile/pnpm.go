package lockfile

import (
	"strconv"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// PNPM parses pnpm-lock.yaml (lockfile versions 5, 6 and 9).
//
// Every installed package is a key under "packages:", whose form changed over time:
//
//	v5: /lodash/4.17.21   /react-dom/18.2.0_react@18.2.0
//	v6: /lodash@4.17.21   /debug@4.3.4(supports-color@8.1.1)
//	v9: lodash@4.17.21    '@babel/core@7.24.7'
//
// Direct dependencies are listed at the top level (v5, v6) or per workspace
// package under "importers:" (v9, and v6 workspaces).
type PNPM struct{}

// Ecosystem implements Parser.
func (PNPM) Ecosystem() string { return config.EcosystemNPM }

// Files implements Parser.
func (PNPM) Files() []string { return config.PNPMLockfiles }

// pnpmDepSections list a project's own dependencies.
var pnpmDepSections = map[string]bool{"dependencies": true, "devDependencies": true, "optionalDependencies": true}

// pnpmModernVersion is used when the file does not say which format it is.
const pnpmModernVersion = 9

// Parse implements Parser. Unknown lines are skipped, so a damaged file yields
// fewer dependencies rather than an error.
func (PNPM) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	major := pnpmModernVersion
	direct := map[string]bool{}
	var deps []domain.Dependency
	section := ""           // current top-level key
	inImporterDeps := false // inside importers/<project>/dependencies

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, isKey := yamlKey(trimmed)
		switch n := indent(line); {
		case n == 0:
			section, inImporterDeps = key, false
			if key == "lockfileVersion" {
				major = pnpmMajor(value, major)
			}
		case section == "packages" && n == 2 && isKey:
			if name, version, ok := pnpmPackageKey(key, major); ok {
				deps = append(deps, domain.Dependency{
					Ecosystem: config.EcosystemNPM, Name: name, Version: version, Lockfile: filePath,
				})
			}
		case pnpmDepSections[section] && n == 2 && isKey:
			direct[key] = true
		case section == "importers" && n == 4:
			inImporterDeps = pnpmDepSections[key]
		case section == "importers" && n == 2:
			inImporterDeps = false
		case section == "importers" && n == 6 && inImporterDeps && isKey:
			direct[key] = true
		}
	}
	for i := range deps {
		deps[i].Direct = direct[deps[i].Name]
	}
	return dedupe(deps), nil
}

// yamlKey splits a "key: value" line, unquoting the key.
func yamlKey(line string) (key, value string, ok bool) {
	i := strings.LastIndex(line, ":")
	if strings.HasPrefix(line, "'") || strings.HasPrefix(line, `"`) {
		end := strings.IndexByte(line[1:], line[0])
		if end < 0 {
			return "", "", false
		}
		rest := line[end+2:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return line[1 : end+1], strings.TrimSpace(rest[1:]), true
	}
	if j := strings.Index(line, ": "); j >= 0 {
		i = j
	} else if !strings.HasSuffix(line, ":") {
		return "", "", false
	}
	return line[:i], strings.TrimSpace(line[i+1:]), true
}

func pnpmMajor(value string, fallback int) int {
	v := unquote(value)
	if dot := strings.IndexByte(v, '.'); dot >= 0 {
		v = v[:dot]
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	return fallback
}

// pnpmPackageKey turns a packages: key into name and version.
func pnpmPackageKey(key string, major int) (string, string, bool) {
	key = strings.TrimPrefix(key, "/")
	var name, version string
	if major < 6 {
		i := strings.LastIndex(key, "/")
		if i <= 0 {
			return "", "", false
		}
		name, version = key[:i], key[i+1:]
		if j := strings.IndexByte(version, '_'); j >= 0 { // peer dependency suffix
			version = version[:j]
		}
	} else {
		if j := strings.IndexByte(key, '('); j >= 0 { // peer dependency suffix
			key = key[:j]
		}
		i := strings.LastIndex(key, "@")
		if i <= 0 {
			return "", "", false
		}
		name, version = key[:i], key[i+1:]
	}
	if name == "" || !looksLikeVersion(version) {
		return "", "", false // git, tarball, file: and link: packages
	}
	return name, version, true
}
