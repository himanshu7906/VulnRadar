package lockfile

import "testing"

const goMod = `module example.com/app

go 1.22

require github.com/gin-gonic/gin v1.9.0

require (
	golang.org/x/net v0.17.0 // indirect
	github.com/old/lib v1.0.0
	example.com/local v0.0.0
	"github.com/quoted/mod" v2.1.0+incompatible
)

replace github.com/old/lib => github.com/fork/lib v1.0.1

replace (
	example.com/local => ../local
	golang.org/x/net v0.16.0 => golang.org/x/net v0.18.0
)
`

func TestGoMod(t *testing.T) {
	deps, err := GoMod{}.Parse("go.mod", []byte(goMod))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	direct := map[string]bool{}
	for _, d := range deps {
		if d.Ecosystem != "Go" {
			t.Errorf("%s: ecosystem %q", d.Name, d.Ecosystem)
		}
		got[d.Name], direct[d.Name] = d.Version, d.Direct
	}
	expectDeps(t, got, map[string]string{
		"github.com/gin-gonic/gin": "v1.9.0",
		"golang.org/x/net":         "v0.17.0", // the replace is for another version
		"github.com/fork/lib":      "v1.0.1",  // replaced by a fork
		"github.com/quoted/mod":    "v2.1.0+incompatible",
	}, "example.com/local", "github.com/old/lib", "example.com/app")
	if !direct["github.com/gin-gonic/gin"] || direct["golang.org/x/net"] {
		t.Errorf("direct: %v", direct)
	}
}
