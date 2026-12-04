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

// IsSourceFile reports whether a repo path is application source worth scanning.
func IsSourceFile(p string) bool {
	normalized := "/" + p
	for _, seg := range config.IgnoredPathSegments {
		if strings.Contains(normalized, "/"+seg) {
			return false
		}
	}
	ext := path.Ext(p)
	for _, want := range config.SourceExtensions {
		if ext == want {
			return true
		}
	}
	return false
}

// importPattern matches require("pkg"), import("pkg"), from "pkg" and bare import "pkg",
// including sub-paths like "pkg/fp" but not other packages like "pkg-es".
func importPattern(pkg string) *regexp.Regexp {
	q := regexp.QuoteMeta(pkg)
	return regexp.MustCompile(`(?:require\(\s*|import\(\s*|\bfrom\s+|\bimport\s+)['"]` + q + `(?:/[^'"]*)?['"]`)
}

// FindImports returns one Evidence per line of content that imports pkg.
func FindImports(filePath string, content []byte, pkg string) []domain.Evidence {
	re := importPattern(pkg)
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

// Scan searches all files for imports of pkg, capped at MaxEvidencePerMatch results.
func Scan(files map[string][]byte, pkg string) []domain.Evidence {
	var out []domain.Evidence
	for p, content := range files {
		out = append(out, FindImports(p, content, pkg)...)
		if len(out) >= config.MaxEvidencePerMatch {
			return out[:config.MaxEvidencePerMatch]
		}
	}
	return out
}
