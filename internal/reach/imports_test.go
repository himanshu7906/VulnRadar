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
	ev := FindImports("src/app.ts", []byte(src), "npm", "lodash")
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
	ev := FindImports("a.js", []byte(`import x from "@scope/pkg/sub";`), "npm", "@scope/pkg")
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

func TestFindPythonImports(t *testing.T) {
	src := `import os
import yaml
from yaml.loader import SafeLoader
import json, requests as rq  # http
from requests_toolbelt import x
import requestsx
# import requests
`
	if ev := FindImports("app.py", []byte(src), "PyPI", "pyyaml"); len(ev) != 2 || ev[0].Line != 2 || ev[1].Line != 3 {
		t.Errorf("pyyaml imports: %+v", ev)
	}
	if ev := FindImports("app.py", []byte(src), "PyPI", "requests"); len(ev) != 1 || ev[0].Line != 4 {
		t.Errorf("requests imports: %+v", ev)
	}
	if ev := FindImports("app.py", []byte("from zope_interface import x\n"), "PyPI", "zope-interface"); len(ev) != 1 {
		t.Errorf("dash should map to underscore: %+v", ev)
	}
}

func TestFindGoImports(t *testing.T) {
	src := `package main

import (
	"fmt"
	gin "github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/gin-gonic/ginx"
)
`
	ev := FindImports("main.go", []byte(src), "Go", "github.com/gin-gonic/gin")
	if len(ev) != 2 || ev[0].Line != 5 || ev[1].Line != 6 {
		t.Errorf("gin imports: %+v", ev)
	}
}

func TestScanOnlyLooksAtTheEcosystemsFiles(t *testing.T) {
	files := map[string][]byte{
		"web/app.js":  []byte(`const yaml = require("yaml")`),
		"svc/main.py": []byte("import yaml\n"),
		".venv/x.py":  []byte("import yaml\n"),
		"cmd/main.go": []byte(`import "yaml"`),
	}
	ev := Scan(files, "PyPI", "pyyaml")
	if len(ev) != 1 || ev[0].Path != "svc/main.py" {
		t.Errorf("python scan: %+v", ev)
	}
	if !IsSourceFile("svc/main.py") || !IsSourceFile("cmd/main.go") || IsSourceFile(".venv/lib/x.py") {
		t.Error("IsSourceFile should accept Python and Go sources and skip virtualenvs")
	}
}
