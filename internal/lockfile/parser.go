// Package lockfile turns lockfiles into resolved dependency lists.
// Add an ecosystem by implementing Parser and registering it in DefaultRegistry.
package lockfile

import (
	"path"

	"vulnradar/internal/domain"
)

// Parser parses one lockfile format.
type Parser interface {
	Ecosystem() string
	// Files lists the lockfile names (base names) this parser understands.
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
	return NewRegistry(NPM{}, Yarn{}, PNPM{})
}

// Find returns the parser for a file path, or nil.
func (r *Registry) Find(filePath string) Parser {
	base := path.Base(filePath)
	for _, p := range r.parsers {
		for _, f := range p.Files() {
			if f == base {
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

// Paths lists root-level lockfile paths to fetch from a repo.
func (r *Registry) Paths() []string {
	var out []string
	for _, p := range r.parsers {
		out = append(out, p.Files()...)
	}
	return out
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
