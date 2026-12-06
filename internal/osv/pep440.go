package osv

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// PEP 440 is the version scheme of Python packages (PyPI). It differs from semver:
// "1.0" equals "1.0.0", and pre-, post- and dev-releases sort in their own way
// (1.0.dev1 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1).
var pep440Pattern = regexp.MustCompile(`(?i)^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

// Sort keys for missing parts: a missing pre-release sorts after any pre-release,
// a missing post-release before any post-release, a missing dev-release after any.
const (
	pep440Low  = -1
	pep440High = 1 << 30
)

type pep440Version struct {
	epoch   int
	release []int
	pre     [2]int // phase (0 a, 1 b, 2 rc) and number
	post    int
	dev     int
}

func parsePEP440(v string) (pep440Version, error) {
	m := pep440Pattern.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return pep440Version{}, fmt.Errorf("%w: %q is not a PEP 440 version", ErrInvalidVersion, v)
	}
	out := pep440Version{epoch: atoi(m[1]), pre: [2]int{pep440High, 0}, post: pep440Low, dev: pep440High}
	for _, part := range strings.Split(m[2], ".") {
		out.release = append(out.release, atoi(part))
	}
	if m[3] != "" {
		out.pre = [2]int{prePhase(strings.ToLower(m[3])), atoi(m[4])}
	}
	switch {
	case m[5] != "":
		out.post = atoi(m[5])
	case m[6] != "":
		out.post = atoi(m[7])
	}
	if m[8] != "" {
		out.dev = atoi(m[9])
		if m[3] == "" && out.post == pep440Low {
			out.pre = [2]int{pep440Low, 0} // 1.0.dev1 sorts before 1.0a1
		}
	}
	return out, nil
}

func prePhase(s string) int {
	switch s {
	case "a", "alpha":
		return 0
	case "b", "beta":
		return 1
	default: // c, rc, pre, preview
		return 2
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s) // "" means 0; the pattern guarantees digits
	return n
}

// comparePEP440 returns -1, 0 or +1. Both versions must be valid.
func comparePEP440(a, b pep440Version) int {
	if c := cmpInt(a.epoch, b.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(a.release), len(b.release)); i++ {
		if c := cmpInt(at(a.release, i), at(b.release, i)); c != 0 {
			return c
		}
	}
	for _, pair := range [][2]int{{a.pre[0], b.pre[0]}, {a.pre[1], b.pre[1]}, {a.post, b.post}, {a.dev, b.dev}} {
		if c := cmpInt(pair[0], pair[1]); c != 0 {
			return c
		}
	}
	return 0
}

func at(s []int, i int) int {
	if i < len(s) {
		return s[i]
	}
	return 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
