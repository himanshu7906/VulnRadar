package lockfile

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
	"vulnradar/internal/osv"
)

// pypiDep builds a Python dependency with its PEP 503 name.
func pypiDep(filePath, name, version string, direct bool) domain.Dependency {
	return domain.Dependency{
		Ecosystem: config.EcosystemPyPI, Name: osv.NormalizeName(config.EcosystemPyPI, name),
		Version: version, Direct: direct, Lockfile: filePath,
	}
}

// ---- requirements.txt ----

// Requirements parses pip requirements files (requirements.txt, requirements-dev.txt, ...).
// Only exact pins ("django==4.2.7") name an installed version; ranges such as
// "django>=4" are skipped because the installed version is unknown.
type Requirements struct{}

// Ecosystem implements Parser.
func (Requirements) Ecosystem() string { return config.EcosystemPyPI }

// Files implements Parser.
func (Requirements) Files() []string { return config.RequirementsFiles }

// requirementPin matches "name[extras] == version", the only form with a known version.
var requirementPin = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9!+._-]+)$`)

// Parse implements Parser.
func (Requirements) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	var deps []domain.Dependency
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\\\n", " ") // line continuations
	for _, line := range strings.Split(text, "\n") {
		line = stripComment(line)
		if marker := strings.IndexByte(line, ';'); marker >= 0 {
			line = line[:marker] // environment marker: "; python_version < '3.11'"
		}
		if hash := strings.Index(line, " --"); hash >= 0 {
			line = line[:hash] // per-line options such as --hash=sha256:...
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue // -r other.txt, -e ., --index-url ...
		}
		if m := requirementPin.FindStringSubmatch(line); m != nil {
			deps = append(deps, pypiDep(filePath, m[1], m[2], true))
		}
	}
	return dedupe(deps), nil
}

func stripComment(line string) string {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return ""
	}
	if i := strings.Index(line, " #"); i >= 0 {
		return line[:i]
	}
	return line
}

// ---- poetry.lock and uv.lock ----

// Poetry parses poetry.lock. Packages from git, local folders, files or URLs are
// skipped: advisories only describe packages published on an index.
type Poetry struct{}

// Ecosystem implements Parser.
func (Poetry) Ecosystem() string { return config.EcosystemPyPI }

// Files implements Parser.
func (Poetry) Files() []string { return config.PoetryLockfiles }

// Parse implements Parser.
func (Poetry) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	return parseTOMLPackages(filePath, data), nil
}

// UV parses uv.lock. Only packages from a registry are listed; the project itself
// (editable or virtual) and git or path sources are skipped.
type UV struct{}

// Ecosystem implements Parser.
func (UV) Ecosystem() string { return config.EcosystemPyPI }

// Files implements Parser.
func (UV) Files() []string { return config.UVLockfiles }

// Parse implements Parser.
func (UV) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	return parseTOMLPackages(filePath, data), nil
}

// tomlLocalSources are poetry [package.source] types that are not a package index.
var tomlLocalSources = map[string]bool{"git": true, "directory": true, "file": true, "url": true}

type tomlPackage struct {
	name, version string
	local         bool
}

// parseTOMLPackages reads the [[package]] tables shared by poetry.lock and uv.lock.
// It is a small line reader rather than a full TOML parser: both files are machine
// written with one key per line.
func parseTOMLPackages(filePath string, data []byte) []domain.Dependency {
	var deps []domain.Dependency
	var cur *tomlPackage
	table := "" // current table header
	flush := func() {
		if cur != nil && cur.name != "" && looksLikeVersion(cur.version) && !cur.local {
			deps = append(deps, pypiDep(filePath, cur.name, cur.version, false))
		}
		cur = nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			table = strings.Trim(line, "[] ")
			if line == "[[package]]" {
				flush()
				cur = &tomlPackage{}
			}
			continue
		}
		if cur == nil {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case table == "package" && key == "name":
			cur.name = unquote(value)
		case table == "package" && key == "version":
			cur.version = unquote(value)
		case table == "package" && key == "source": // uv: source = { registry = "..." }
			cur.local = !strings.Contains(value, "registry")
		case table == "package.source" && key == "type": // poetry
			cur.local = tomlLocalSources[unquote(value)]
		}
	}
	flush()
	return dedupe(deps)
}

// ---- Pipfile.lock ----

// Pipenv parses Pipfile.lock (JSON). Packages without a pinned version (git or
// local paths) are skipped.
type Pipenv struct{}

// Ecosystem implements Parser.
func (Pipenv) Ecosystem() string { return config.EcosystemPyPI }

// Files implements Parser.
func (Pipenv) Files() []string { return config.PipenvLockfiles }

// Parse implements Parser.
func (Pipenv) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filePath, err)
	}
	var deps []domain.Dependency
	for _, section := range []string{"default", "develop"} {
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if raw, ok := lock[section]; ok {
			if err := json.Unmarshal(raw, &pkgs); err != nil {
				return nil, fmt.Errorf("parse %s [%s]: %w", filePath, section, err)
			}
		}
		for name, p := range pkgs {
			if v := strings.TrimPrefix(p.Version, "=="); looksLikeVersion(v) {
				deps = append(deps, pypiDep(filePath, name, v, false))
			}
		}
	}
	return dedupe(deps), nil
}
