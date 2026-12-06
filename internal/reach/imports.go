// Package reach locates where source code imports a vulnerable package.
package reach

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"strings"

	"vulnradar/internal/config"
	"vulnradar/internal/domain"
)

// IsSourceFile reports whether a repo path is application source worth scanning,
// in any supported language.
func IsSourceFile(p string) bool {
	for eco := range config.EcosystemSourceExtensions {
		if isSourceFor(eco, p) {
			return true
		}
	}
	return false
}

// isSourceFor reports whether p is source code that could import a package of ecosystem.
func isSourceFor(ecosystem, p string) bool {
	normalized := "/" + p
	for _, seg := range config.IgnoredPathSegments {
		if strings.Contains(normalized, "/"+seg) {
			return false
		}
	}
	ext := path.Ext(p)
	for _, want := range config.EcosystemSourceExtensions[ecosystem] {
		if ext == want {
			return true
		}
	}
	return false
}

// importPattern returns the regular expression that finds imports of pkg in the
// source code of its ecosystem, or nil for an unknown ecosystem.
func importPattern(ecosystem, pkg string) *regexp.Regexp {
	switch ecosystem {
	case config.EcosystemNPM:
		// require("pkg"), import("pkg"), from "pkg" and bare import "pkg", including
		// sub-paths like "pkg/fp" but not other packages like "pkg-es".
		q := regexp.QuoteMeta(pkg)
		return regexp.MustCompile(`(?:require\(\s*|import\(\s*|\bfrom\s+|\bimport\s+)['"]` + q + `(?:/[^'"]*)?['"]`)
	case config.EcosystemGo:
		// "module/path" or a package inside it ("module/path/sub"), as Go imports are written.
		return regexp.MustCompile(`"` + regexp.QuoteMeta(pkg) + `(?:/[^"]*)?"`)
	case config.EcosystemPyPI:
		// import mod / import a, mod.sub as m / from mod import x / from mod.sub import x
		alts := make([]string, 0, 2)
		for _, m := range pythonModules(pkg) {
			alts = append(alts, regexp.QuoteMeta(m))
		}
		mod := `(?:` + strings.Join(alts, "|") + `)(?:\.[\w.]+)?`
		return regexp.MustCompile(`^\s*(?:from\s+` + mod + `\s+import\b|import\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*` + mod + `(?:\s+as\s+\w+)?\s*(?:,|#|$))`)
	}
	return nil
}

// pythonModules lists the import names of a Python package (PEP 503 name).
func pythonModules(pkg string) []string {
	if names, ok := config.PythonImportNames[pkg]; ok {
		return names
	}
	return []string{strings.ReplaceAll(pkg, "-", "_")}
}

// FindImports returns one Evidence per line of content that imports pkg.
func FindImports(filePath string, content []byte, ecosystem, pkg string) []domain.Evidence {
	re := importPattern(ecosystem, pkg)
	if re == nil {
		return nil
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), config.MaxSourceFileBytes)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	var out []domain.Evidence
	for i, line := range lines {
		if !re.MatchString(line) {
			continue
		}
		out = append(out, domain.Evidence{Path: filePath, Line: i + 1, Snippet: snippet(lines, i)})
	}
	return out
}

func snippet(lines []string, i int) string {
	start := max(0, i-config.SnippetContextLines)
	end := min(len(lines), i+config.SnippetContextLines+1)
	return strings.Join(lines[start:end], "\n")
}

// Scan searches the ecosystem's source files for imports of pkg, capped at
// MaxEvidencePerMatch results.
func Scan(files map[string][]byte, ecosystem, pkg string) []domain.Evidence {
	var out []domain.Evidence
	for p, content := range files {
		if !isSourceFor(ecosystem, p) {
			continue
		}
		out = append(out, FindImports(p, content, ecosystem, pkg)...)
		if len(out) >= config.MaxEvidencePerMatch {
			return out[:config.MaxEvidencePerMatch]
		}
	}
	return out
}
