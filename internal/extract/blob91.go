package extract

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// The PolinRider A10 loaders (late 2026) keep every string in one blob:
//
//	function a(s){var c="<91-character alphabet>",...}   // base91 decoder
//	function b(o,n){return a(c.slice(o,o+n))}
//	var c="<blob>"
//
// and the code reads b(0x12,0x40). Decoding the blob statically gives the
// wallet and RPC list whether or not emulation reaches the lookup.
var (
	b91Alpha  = regexp.MustCompile(`function\s+([\w$]+)\(\s*[\w$]+\s*\)\s*\{\s*var\s+[\w$]+\s*=\s*"((?:[^"\\]|\\.){91,200})"`)
	b91Slicer = regexp.MustCompile(`function\s+([\w$]+)\(\s*([\w$]+)\s*,\s*([\w$]+)\s*\)\s*\{\s*return\s+([\w$]+)\(\s*([\w$]+)\.slice\(\s*([\w$]+)\s*,\s*([\w$]+)\s*\+\s*([\w$]+)\s*\)\s*\)`)
)

func b91Decode(s, alpha string) []byte {
	v, b, n := -1, 0, 0
	var out []byte
	for _, ch := range s {
		c := strings.IndexRune(alpha, ch)
		if c < 0 {
			continue
		}
		if v < 0 {
			v = c
			continue
		}
		v += c * 91
		b |= v << n
		if v&8191 > 88 {
			n += 13
		} else {
			n += 14
		}
		for {
			out = append(out, byte(b&255))
			b >>= 8
			n -= 8
			if n <= 7 {
				break
			}
		}
		v = -1
	}
	if v >= 0 {
		out = append(out, byte((b|v<<n)&255))
	}
	return out
}

func jsString(lit string) (string, bool) {
	var s string
	if err := json.Unmarshal([]byte(`"`+lit+`"`), &s); err != nil {
		return "", false
	}
	return s, true
}

// blob91Strings returns the strings of an A10-style blob, or nil.
func blob91Strings(code string) []string {
	am := b91Alpha.FindStringSubmatch(code)
	sm := b91Slicer.FindStringSubmatch(code)
	if am == nil || sm == nil || sm[4] != am[1] || sm[6] != sm[2] || sm[7] != sm[2] || sm[8] != sm[3] {
		return nil
	}
	alpha, ok := jsString(am[2])
	if !ok || len([]rune(alpha)) != 91 {
		return nil
	}
	blobRe := regexp.MustCompile(`var\s+` + regexp.QuoteMeta(sm[5]) + `\s*=\s*"((?:[^"\\]|\\.)*)"`)
	var blob string
	for _, m := range blobRe.FindAllStringSubmatch(code, -1) {
		if m[1] == am[2] {
			continue // the decoder's alphabet, declared under the same name
		}
		if s, ok := jsString(m[1]); ok && len(s) > len(blob) {
			blob = s
		}
	}
	if blob == "" {
		return nil
	}
	call := regexp.MustCompile(`\b` + regexp.QuoteMeta(sm[1]) + `\(\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*\)`)
	runes := []rune(blob)
	var out []string
	seen := map[string]bool{}
	for _, m := range call.FindAllStringSubmatch(code, -1) {
		off, err1 := strconv.ParseInt(m[1], 0, 64)
		n, err2 := strconv.ParseInt(m[2], 0, 64)
		if err1 != nil || err2 != nil || off < 0 || n < 0 || off+n > int64(len(runes)) {
			continue
		}
		s := string(b91Decode(string(runes[off:off+n]), alpha))
		if !printable(s) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func printable(s string) bool {
	if s == "" {
		return false
	}
	bad := 0
	for _, r := range s {
		if r == '\uFFFD' || (r < 0x20 && r != '\n' && r != '\t') {
			bad++
		}
	}
	return bad*10 < len([]rune(s))
}
