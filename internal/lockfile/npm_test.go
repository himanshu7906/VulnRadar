package lockfile

import (
	"testing"

	"vulnradar/internal/domain"
)

func findDep(deps []domain.Dependency, name, version string) *domain.Dependency {
	for i := range deps {
		if deps[i].Name == name && deps[i].Version == version {
			return &deps[i]
		}
	}
	return nil
}

func TestNPMParseV3(t *testing.T) {
	data := []byte(`{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "app", "dependencies": {"express": "^4.0.0"}},
	    "node_modules/express": {"version": "4.17.1"},
	    "node_modules/express/node_modules/qs": {"version": "6.7.0"},
	    "node_modules/@scope/pkg": {"version": "1.0.0", "dev": true},
	    "node_modules/local": {"link": true, "resolved": "../local"}
	  }
	}`)
	deps, err := NPM{}.Parse("package-lock.json", data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 3 {
		t.Fatalf("want 3 deps, got %d: %+v", len(deps), deps)
	}
	express := findDep(deps, "express", "4.17.1")
	if express == nil || !express.Direct || express.Ecosystem != "npm" {
		t.Fatalf("express missing or not direct: %+v", express)
	}
	if qs := findDep(deps, "qs", "6.7.0"); qs == nil || qs.Direct {
		t.Fatalf("qs missing or wrongly direct: %+v", qs)
	}
	if findDep(deps, "@scope/pkg", "1.0.0") == nil {
		t.Fatal("scoped package missing")
	}
}

func TestNPMParseV1Nested(t *testing.T) {
	data := []byte(`{
	  "lockfileVersion": 1,
	  "dependencies": {
	    "lodash": {"version": "4.17.20"},
	    "a": {"version": "1.0.0", "dependencies": {"lodash": {"version": "3.0.0"}}}
	  }
	}`)
	deps, err := NPM{}.Parse("package-lock.json", data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if findDep(deps, "lodash", "4.17.20") == nil || findDep(deps, "lodash", "3.0.0") == nil {
		t.Fatalf("nested versions missing: %+v", deps)
	}
}

func TestNPMParseDedupes(t *testing.T) {
	data := []byte(`{"packages": {
	  "node_modules/a/node_modules/x": {"version": "1.0.0"},
	  "node_modules/b/node_modules/x": {"version": "1.0.0"}}}`)
	deps, err := NPM{}.Parse("package-lock.json", data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 1 {
		t.Fatalf("want 1 deduped dep, got %d", len(deps))
	}
}

func TestNPMParseInvalidJSON(t *testing.T) {
	if _, err := (NPM{}).Parse("package-lock.json", []byte("{not json")); err == nil {
		t.Fatal("expected error for invalid json")
	}
}

func TestRegistryFind(t *testing.T) {
	r := DefaultRegistry()
	if r.Find("package-lock.json") == nil {
		t.Fatal("npm parser not found for package-lock.json")
	}
	if r.Find("Cargo.lock") != nil {
		t.Fatal("unexpected parser for Cargo.lock")
	}
	if len(r.Paths()) == 0 {
		t.Fatal("registry should list lockfile paths")
	}
}
