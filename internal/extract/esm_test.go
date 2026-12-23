package extract

import (
	"strings"
	"testing"

	"github.com/n4uu/crumble/internal/jsdeob"
)

func TestESMToCJS(t *testing.T) {
	src := `import { createRequire } from 'module';
const require = createRequire(import.meta.url);
import path, { join as j } from "path";
import * as fs from 'fs';
import './side-effect.js';
/** @type {import('next').NextConfig} */
const nextConfig = { images: {} };
export const extra = 1;
export { nextConfig as cfg };
export default nextConfig;
global.i = 'A10';`
	out, ok := esmToCJS(src)
	if !ok {
		t.Fatal("ES module syntax not detected")
	}
	if !jsdeob.Parses(out) {
		t.Fatalf("rewritten source does not parse:\n%s", out)
	}
	for _, want := range []string{
		`const { createRequire } = require('module');`,
		`const path = require("path"); const { join: j } = require("path");`,
		`const fs = require('fs');`,
		`require('./side-effect.js');`,
		`module.exports = nextConfig;`,
		`const extra = 1;`,
		`global.i = 'A10';`,
		`/** @type {import('next').NextConfig} */`, // comments untouched
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "createRequire(") || strings.Contains(out, "import.meta") {
		t.Errorf("leftovers in:\n%s", out)
	}
	if _, ok := esmToCJS("const a = require('x');\nmodule.exports = a;"); ok {
		t.Error("CommonJS reported as ES module")
	}
}
