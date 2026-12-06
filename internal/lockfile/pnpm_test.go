package lockfile

import (
	"testing"

	"vulnradar/internal/domain"
)

const pnpmV5 = `lockfileVersion: 5.4

specifiers:
  express: ^4.17.1
  lodash: ^4.17.21

dependencies:
  express: 4.17.1
  lodash: 4.17.21

devDependencies:
  '@types/node': 18.0.0

packages:

  /@types/node/18.0.0:
    resolution: {integrity: sha512-abc}
    dev: true

  /express/4.17.1:
    resolution: {integrity: sha512-def}
    dependencies:
      accepts: 1.3.7
    dev: false

  /accepts/1.3.7:
    resolution: {integrity: sha512-ghi}
    dev: false

  /lodash/4.17.21:
    resolution: {integrity: sha512-jkl}
    dev: false

  /react-dom/18.2.0_react@18.2.0:
    resolution: {integrity: sha512-mno}
    peerDependencies:
      react: ^18.2.0
    dev: false
`

func TestPnpmV5(t *testing.T) {
	deps, err := PNPM{}.Parse("pnpm-lock.yaml", []byte(pnpmV5))
	if err != nil {
		t.Fatal(err)
	}
	expectDeps(t, versions(t, deps), map[string]string{
		"@types/node": "18.0.0", "express": "4.17.1", "accepts": "1.3.7", "lodash": "4.17.21", "react-dom": "18.2.0",
	})
	direct := directNames(deps)
	if !direct["express"] || !direct["lodash"] || !direct["@types/node"] || direct["accepts"] {
		t.Errorf("direct deps: %v", direct)
	}
}

const pnpmV6 = `lockfileVersion: '6.0'

settings:
  autoInstallPeers: true

dependencies:
  lodash:
    specifier: ^4.17.21
    version: 4.17.21

packages:

  /@babel/core@7.22.5:
    resolution: {integrity: sha512-abc}
    dependencies:
      debug: 4.3.4(supports-color@8.1.1)

  /debug@4.3.4(supports-color@8.1.1):
    resolution: {integrity: sha512-def}

  /lodash@4.17.21:
    resolution: {integrity: sha512-ghi}
    dev: false
`

func TestPnpmV6(t *testing.T) {
	deps, err := PNPM{}.Parse("pnpm-lock.yaml", []byte(pnpmV6))
	if err != nil {
		t.Fatal(err)
	}
	expectDeps(t, versions(t, deps), map[string]string{"@babel/core": "7.22.5", "debug": "4.3.4", "lodash": "4.17.21"},
		"supports-color", "autoInstallPeers")
	if d := directNames(deps); !d["lodash"] || d["debug"] {
		t.Errorf("direct deps: %v", d)
	}
}

const pnpmV9 = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@babel/core':
        specifier: ^7.24.0
        version: 7.24.7
      local-lib:
        specifier: link:../local-lib
        version: link:../local-lib
    devDependencies:
      vitest:
        specifier: ^1.6.0
        version: 1.6.0(@types/node@20.14.2)

  packages/web:
    dependencies:
      react:
        specifier: ^18.3.1
        version: 18.3.1

packages:

  '@babel/core@7.24.7':
    resolution: {integrity: sha512-abc}
    engines: {node: '>=6.9.0'}

  '@types/node@20.14.2':
    resolution: {integrity: sha512-def}

  react@18.3.1:
    resolution: {integrity: sha512-ghi}

  vitest@1.6.0:
    resolution: {integrity: sha512-jkl}

  my-fork@https://codeload.github.com/me/fork/tar.gz/abc123:
    resolution: {tarball: https://codeload.github.com/me/fork/tar.gz/abc123}
    version: 1.0.0

snapshots:

  '@babel/core@7.24.7':
    dependencies:
      debug: 4.3.5

  vitest@1.6.0(@types/node@20.14.2):
    dependencies:
      '@types/node': 20.14.2
`

func TestPnpmV9(t *testing.T) {
	deps, err := PNPM{}.Parse("pnpm-lock.yaml", []byte(pnpmV9))
	if err != nil {
		t.Fatal(err)
	}
	expectDeps(t, versions(t, deps), map[string]string{
		"@babel/core": "7.24.7", "@types/node": "20.14.2", "react": "18.3.1", "vitest": "1.6.0",
	}, "my-fork", "local-lib", "debug", "excludeLinksFromLockfile")
	d := directNames(deps)
	if !d["@babel/core"] || !d["vitest"] || !d["react"] || d["@types/node"] {
		t.Errorf("direct deps (all workspace packages count): %v", d)
	}
}

func TestPnpmGarbage(t *testing.T) {
	for _, in := range []string{"", "lockfileVersion: '9.0'\n", "packages:\n  ???\n"} {
		deps, err := PNPM{}.Parse("pnpm-lock.yaml", []byte(in))
		if err != nil || len(deps) != 0 {
			t.Errorf("%q: deps=%v err=%v", in, deps, err)
		}
	}
}

func TestRegistryKnowsNodeLockfiles(t *testing.T) {
	r := DefaultRegistry()
	for _, f := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml"} {
		if !r.IsLockfile(f) {
			t.Errorf("%s should be supported", f)
		}
	}
}

func directNames(deps []domain.Dependency) map[string]bool {
	out := map[string]bool{}
	for _, d := range deps {
		if d.Direct {
			out[d.Name] = true
		}
	}
	return out
}

func TestSelectFindsLockfilesInSubfolders(t *testing.T) {
	got := DefaultRegistry().Select([]string{
		"README.md",
		"package-lock.json",
		"apps/web/yarn.lock",
		"packages/api/pnpm-lock.yaml",
		"node_modules/left-pad/package-lock.json",
		"test/fixtures/old/package-lock.json",
		"apps/web/package.json",
	})
	want := []string{"apps/web/yarn.lock", "package-lock.json", "packages/api/pnpm-lock.yaml"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
