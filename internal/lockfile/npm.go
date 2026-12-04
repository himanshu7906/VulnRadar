package lockfile

import (
	"encoding/json"
	"fmt"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

const npmModulesPrefix = "node_modules/"

// NPM parses package-lock.json / npm-shrinkwrap.json (lockfile v1, v2 and v3).
type NPM struct{}

type npmLock struct {
	Packages     map[string]npmPackage `json:"packages"`
	Dependencies map[string]npmV1Dep   `json:"dependencies"`
}

type npmPackage struct {
	Version         string            `json:"version"`
	Link            bool              `json:"link"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// Ecosystem implements Parser.
func (NPM) Ecosystem() string { return config.EcosystemNPM }

// Files implements Parser.
func (NPM) Files() []string { return config.NPMLockfiles }

// Parse implements Parser.
func (n NPM) Parse(filePath string, data []byte) ([]domain.Dependency, error) {
	var lock npmLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filePath, err)
	}
	var deps []domain.Dependency
	if len(lock.Packages) > 0 {
		deps = n.fromPackages(filePath, lock.Packages)
	} else {
		root := map[string]bool{}
		for name := range lock.Dependencies {
			root[name] = true
		}
		deps = n.fromV1(filePath, lock.Dependencies, root, true)
	}
	return dedupe(deps), nil
}

// fromPackages handles lockfile v2/v3 ("packages" keyed by install path).
func (NPM) fromPackages(filePath string, pkgs map[string]npmPackage) []domain.Dependency {
	direct := map[string]bool{}
	if root, ok := pkgs[""]; ok {
		for name := range root.Dependencies {
			direct[name] = true
		}
		for name := range root.DevDependencies {
			direct[name] = true
		}
	}
	deps := make([]domain.Dependency, 0, len(pkgs))
	for key, p := range pkgs {
		if key == "" || p.Link || p.Version == "" {
			continue
		}
		idx := strings.LastIndex(key, npmModulesPrefix)
		if idx < 0 {
			continue // workspace package, not an installed dependency
		}
		name := key[idx+len(npmModulesPrefix):]
		topLevel := key == npmModulesPrefix+name
		deps = append(deps, domain.Dependency{
			Ecosystem: config.EcosystemNPM,
			Name:      name,
			Version:   p.Version,
			Direct:    topLevel && direct[name],
			Lockfile:  filePath,
		})
	}
	return deps
}

// fromV1 handles lockfile v1 (nested "dependencies").
func (n NPM) fromV1(filePath string, deps map[string]npmV1Dep, root map[string]bool, top bool) []domain.Dependency {
	var out []domain.Dependency
	for name, d := range deps {
		if d.Version != "" {
			out = append(out, domain.Dependency{
				Ecosystem: config.EcosystemNPM,
				Name:      name,
				Version:   d.Version,
				Direct:    top && root[name],
				Lockfile:  filePath,
			})
		}
		out = append(out, n.fromV1(filePath, d.Dependencies, root, false)...)
	}
	return out
}
