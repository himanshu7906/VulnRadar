// Package lockfile turns lockfiles into resolved dependency lists.
// Add an ecosystem by implementing Parser and registering it in DefaultRegistry.
package lockfile

import (
	"path"
	"sort"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// Parser parses one lockfile format.
type Parser interface {
	Ecosystem() string
	// Files lists the lockfile names this parser understands. Each is a base name
	// or a path.Match pattern such as "requirements*.txt".
	Files() []string
	Parse(filePath string, data []byte) ([]domain.Dependency, error)
}

// Registry maps lockfile names to parsers.
type Registry struct {
	parsers []Parser
}

// NewRegistry builds a registry from parsers.
func NewRegistry(parsers ...Parser) *Registry {
	return &Registry{parsers: parsers}
}

// DefaultRegistry returns every built-in parser.
func DefaultRegistry() *Registry {
	return NewRegistry(NPM{}, Yarn{}, PNPM{}, Requirements{}, Poetry{}, UV{}, Pipenv{}, GoMod{})
}

// Find returns the parser for a file path (in any folder), or nil.
func (r *Registry) Find(filePath string) Parser {
	base := path.Base(filePath)
	for _, p := range r.parsers {
		for _, f := range p.Files() {
			if ok, _ := path.Match(f, base); ok {
				return p
			}
		}
	}
	return nil
}

// IsLockfile reports whether a path is a supported lockfile.
func (r *Registry) IsLockfile(filePath string) bool {
	return r.Find(filePath) != nil
}

// Select picks the lockfiles to read from a repo's file list: every supported
// lockfile in any folder, except copies inside installed packages, virtual
// environments and test fixtures. The result is sorted and capped at
// config.MaxLockfilesPerRepo so a huge monorepo cannot flood the scanner.
func (r *Registry) Select(paths []string) []string {
	var out []string
	for _, p := range paths {
		if r.IsLockfile(p) && !inIgnoredDir(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	if len(out) > config.MaxLockfilesPerRepo {
		out = out[:config.MaxLockfilesPerRepo]
	}
	return out
}

func inIgnoredDir(p string) bool {
	normalized := "/" + p
	for _, dir := range config.IgnoredLockfileDirs {
		if strings.Contains(normalized, "/"+dir) {
			return true
		}
	}
	return false
}

// dedupe removes repeated name@version pairs, keeping Direct=true if any copy is direct.
func dedupe(deps []domain.Dependency) []domain.Dependency {
	index := make(map[string]int, len(deps))
	out := make([]domain.Dependency, 0, len(deps))
	for _, d := range deps {
		key := d.Ecosystem + "|" + d.Name + "@" + d.Version
		if i, ok := index[key]; ok {
			out[i].Direct = out[i].Direct || d.Direct
			continue
		}
		index[key] = len(out)
		out = append(out, d)
	}
	return out
}
