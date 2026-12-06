package lockfile

import (
	"testing"

	"vulnradar/internal/domain"
)

const requirementsTxt = `# pinned by pip-compile
Django==4.2.7 \
    --hash=sha256:abc
requests[socks]==2.31.0 ; python_version >= "3.8"
PyYAML===6.0.1  # yaml
flask>=2.0
numpy
-r base.txt
-e .
git+https://github.com/me/lib.git#egg=lib
mylib @ https://example.com/mylib-1.0.tar.gz
`

func TestRequirements(t *testing.T) {
	deps, err := Requirements{}.Parse("requirements.txt", []byte(requirementsTxt))
	if err != nil {
		t.Fatal(err)
	}
	expectPyPI(t, deps)
	expectDeps(t, versions(t, deps), map[string]string{"django": "4.2.7", "requests": "2.31.0", "pyyaml": "6.0.1"},
		"flask", "numpy", "lib", "mylib")
	if len(deps) != 3 || !deps[0].Direct {
		t.Fatalf("deps: %+v", deps)
	}
}

const poetryLock = `[[package]]
name = "Django"
version = "4.2.7"
description = "web framework"
optional = false
python-versions = ">=3.8"

[package.dependencies]
asgiref = ">=3.6.0,<4"

[[package]]
name = "my-fork"
version = "1.0.0"

[package.source]
type = "git"
url = "https://github.com/me/fork.git"
reference = "main"

[[package]]
name = "private-lib"
version = "2.1.0"

[package.source]
type = "legacy"
url = "https://pypi.example.com/simple"
reference = "private"

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
`

func TestPoetry(t *testing.T) {
	deps, err := Poetry{}.Parse("poetry.lock", []byte(poetryLock))
	if err != nil {
		t.Fatal(err)
	}
	expectPyPI(t, deps)
	expectDeps(t, versions(t, deps), map[string]string{"django": "4.2.7", "private-lib": "2.1.0"}, "my-fork", "asgiref")
}

const uvLock = `version = 1
requires-python = ">=3.12"

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "requests" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "idna" },
]
wheels = [
    { url = "https://files.pythonhosted.org/requests-2.32.3-py3-none-any.whl", hash = "sha256:x", size = 64928 },
]

[[package]]
name = "lib-from-git"
version = "0.3.0"
source = { git = "https://github.com/me/lib?rev=abc" }
`

func TestUV(t *testing.T) {
	deps, err := UV{}.Parse("uv.lock", []byte(uvLock))
	if err != nil {
		t.Fatal(err)
	}
	expectPyPI(t, deps)
	expectDeps(t, versions(t, deps), map[string]string{"requests": "2.32.3"}, "app", "lib-from-git", "idna")
}

const pipfileLock = `{
  "_meta": {"hash": {"sha256": "x"}},
  "default": {
    "Flask": {"hashes": ["sha256:x"], "version": "==2.3.3"},
    "mylib": {"git": "https://github.com/me/mylib.git", "ref": "abc"}
  },
  "develop": {
    "pytest": {"version": "==7.4.0"}
  }
}`

func TestPipenv(t *testing.T) {
	deps, err := Pipenv{}.Parse("Pipfile.lock", []byte(pipfileLock))
	if err != nil {
		t.Fatal(err)
	}
	expectPyPI(t, deps)
	expectDeps(t, versions(t, deps), map[string]string{"flask": "2.3.3", "pytest": "7.4.0"}, "mylib")
	if _, err := (Pipenv{}).Parse("Pipfile.lock", []byte("{")); err == nil {
		t.Error("broken JSON should be an error")
	}
}

func TestRegistryKnowsPythonAndGoFiles(t *testing.T) {
	r := DefaultRegistry()
	for _, f := range []string{"requirements.txt", "requirements-dev.txt", "svc/requirements.txt", "poetry.lock", "uv.lock", "Pipfile.lock", "go.mod"} {
		if !r.IsLockfile(f) {
			t.Errorf("%s should be supported", f)
		}
	}
	for _, f := range []string{"requirements.in", "pyproject.toml", "go.sum"} {
		if r.IsLockfile(f) {
			t.Errorf("%s should not be read", f)
		}
	}
}

func expectPyPI(t *testing.T, deps []domain.Dependency) {
	t.Helper()
	for _, d := range deps {
		if d.Ecosystem != "PyPI" {
			t.Errorf("%s: ecosystem %q", d.Name, d.Ecosystem)
		}
	}
}
