package reach

import "testing"

const src = `import express from "express";
import { merge } from 'lodash';
const _ = require("lodash/fp");
const other = require("lodash-es");
async function load() { return import('lodash'); }
// lodash is great
`

func TestFindImports(t *testing.T) {
	ev := FindImports("src/app.ts", []byte(src), "lodash")
	if len(ev) != 3 {
		t.Fatalf("want 3 imports of lodash, got %d: %+v", len(ev), ev)
	}
	if ev[0].Line != 2 || ev[1].Line != 3 || ev[2].Line != 5 {
		t.Fatalf("unexpected lines: %+v", ev)
	}
	if ev[0].Path != "src/app.ts" || ev[0].Snippet == "" {
		t.Fatalf("missing path/snippet: %+v", ev[0])
	}
}

func TestFindImportsScoped(t *testing.T) {
	ev := FindImports("a.js", []byte(`import x from "@scope/pkg/sub";`), "@scope/pkg")
	if len(ev) != 1 {
		t.Fatalf("scoped import not found: %+v", ev)
	}
}

func TestIsSourceFile(t *testing.T) {
	cases := map[string]bool{
		"src/a.ts":                true,
		"lib/b.jsx":               true,
		"node_modules/x/index.js": false,
		"dist/bundle.js":          false,
		"README.md":               false,
	}
	for path, want := range cases {
		if got := IsSourceFile(path); got != want {
			t.Errorf("IsSourceFile(%q) = %v, want %v", path, got, want)
		}
	}
}
