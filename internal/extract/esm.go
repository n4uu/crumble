package extract

import (
	"regexp"
	"strings"
)

// PolinRider infects whatever config file a project has, and in Next.js
// and Vite projects those are ES modules (next.config.mjs,
// postcss.config.mjs). The JavaScript engine here only parses scripts, so
// the module syntax is rewritten to its CommonJS equivalent first. The
// payload itself is plain script appended after the config.
var (
	esmLine      = regexp.MustCompile(`(?m)^[ \t]*(import\s+[\w$*{]|import\s*['"]|export\s+(default|const|let|var|function|class|async|\{))`)
	importFrom   = regexp.MustCompile(`(?m)^([ \t]*)import\s+([^'";]+?)\s+from\s+(['"][^'"]+['"])\s*;?`)
	importBare   = regexp.MustCompile(`(?m)^([ \t]*)import\s+(['"][^'"]+['"])\s*;?`)
	createReq    = regexp.MustCompile(`(?m)^[ \t]*(const|let|var)\s+require\s*=\s*createRequire\([^)]*\)\s*;?`)
	exportDef    = regexp.MustCompile(`(?m)^([ \t]*)export\s+default\s+`)
	exportDecl   = regexp.MustCompile(`(?m)^([ \t]*)export\s+((async\s+)?function|class|const|let|var)\b`)
	exportList   = regexp.MustCompile(`(?m)^[ \t]*export\s*\{[^}]*\}\s*(from\s*['"][^'"]+['"])?\s*;?`)
	namedImports = regexp.MustCompile(`\s+as\s+`)
)

// esmToCJS rewrites ES module syntax to CommonJS. It reports false when
// the source has none.
func esmToCJS(src string) (string, bool) {
	if !esmLine.MatchString(src) && !strings.Contains(src, "import.meta") {
		return src, false
	}
	out := createReq.ReplaceAllString(src, "")
	out = importFrom.ReplaceAllStringFunc(out, func(m string) string {
		g := importFrom.FindStringSubmatch(m)
		indent, what, mod := g[1], strings.TrimSpace(g[2]), g[3]
		req := "require(" + mod + ")"
		switch {
		case strings.HasPrefix(what, "* as "):
			return indent + "const " + strings.TrimSpace(what[5:]) + " = " + req + ";"
		case strings.HasPrefix(what, "{"):
			return indent + "const " + namedImports.ReplaceAllString(what, ": ") + " = " + req + ";"
		case strings.Contains(what, ","):
			// import def, { a } from 'm'
			i := strings.Index(what, ",")
			def, rest := strings.TrimSpace(what[:i]), strings.TrimSpace(what[i+1:])
			return indent + "const " + def + " = " + req + "; const " + namedImports.ReplaceAllString(rest, ": ") + " = " + req + ";"
		default:
			return indent + "const " + what + " = " + req + ";"
		}
	})
	out = importBare.ReplaceAllString(out, "${1}require(${2});")
	out = exportList.ReplaceAllString(out, "")
	out = exportDef.ReplaceAllString(out, "${1}module.exports = ")
	out = exportDecl.ReplaceAllString(out, "${1}${2}")
	out = strings.ReplaceAll(out, "import.meta.url", `("file://" + __filename)`)
	out = strings.ReplaceAll(out, "import.meta.dirname", "__dirname")
	out = strings.ReplaceAll(out, "import.meta.filename", "__filename")
	return out, true
}
