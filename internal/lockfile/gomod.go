package lockfile

import (
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// GoMod parses go.mod. Since Go 1.17 it lists every module in the build, with
// "// indirect" marking the ones the project does not import itself. replace
// directives are applied: a module replaced by a fork is checked as the fork, and
// one replaced by a local folder is skipped.
type GoMod struct{}

// Ecosystem implements Parser.
func (GoMod) Ecosystem() string { return config.EcosystemGo }

// Files implements Parser.
func (GoMod) Files() []string { return config.GoModFiles }

type goRequire struct {
	path, version string
	indirect      bool
}

type goReplace struct {
	oldVersion      string // "" replaces every version
	newPath, newVer string
	local           bool
}

// Parse implements Parser.
func (GoMod) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	var requires []goRequire
	replaces := map[string][]goReplace{}
	block := "" // "require" or "replace" inside ( ... )
	for _, raw := range strings.Split(string(data), "\n") {
		line, comment, _ := strings.Cut(strings.TrimSpace(raw), "//")
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			continue
		case fields[0] == ")":
			block = ""
			continue
		case len(fields) == 2 && fields[1] == "(":
			block = fields[0]
			continue
		case block == "" && (fields[0] == "require" || fields[0] == "replace"):
			parseGoLine(fields[0], fields[1:], comment, &requires, replaces) // single-line directive
			continue
		}
		if block != "" {
			parseGoLine(block, fields, comment, &requires, replaces)
		}
	}
	var deps []domain.Dependency
	for _, r := range requires {
		name, version, ok := applyReplace(r, replaces[r.path])
		if !ok {
			continue
		}
		deps = append(deps, domain.Dependency{
			Ecosystem: config.EcosystemGo, Name: name, Version: version, Direct: !r.indirect, Lockfile: filePath,
		})
	}
	return dedupe(deps), nil
}

func parseGoLine(block string, fields []string, comment string, requires *[]goRequire, replaces map[string][]goReplace) {
	for i := range fields {
		fields[i] = strings.Trim(fields[i], `"`)
	}
	switch block {
	case "require":
		if len(fields) >= 2 {
			*requires = append(*requires, goRequire{
				path: fields[0], version: fields[1], indirect: strings.TrimSpace(comment) == "indirect",
			})
		}
	case "replace":
		arrow := -1
		for i, f := range fields {
			if f == "=>" {
				arrow = i
			}
		}
		if arrow < 1 || arrow == len(fields)-1 {
			return
		}
		rep := goReplace{newPath: fields[arrow+1]}
		if arrow == 2 {
			rep.oldVersion = fields[1]
		}
		if arrow+2 < len(fields) {
			rep.newVer = fields[arrow+2]
		}
		rep.local = rep.newVer == "" || strings.HasPrefix(rep.newPath, ".") || strings.HasPrefix(rep.newPath, "/")
		replaces[fields[0]] = append(replaces[fields[0]], rep)
	}
}

// applyReplace returns the module actually built. A version-specific replace wins
// over one for every version.
func applyReplace(r goRequire, reps []goReplace) (string, string, bool) {
	var chosen *goReplace
	for i := range reps {
		if reps[i].oldVersion == r.version || (reps[i].oldVersion == "" && chosen == nil) {
			chosen = &reps[i]
		}
	}
	switch {
	case chosen == nil:
		return r.path, r.version, true
	case chosen.local:
		return "", "", false
	default:
		return chosen.newPath, chosen.newVer, true
	}
}
