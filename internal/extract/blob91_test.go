package extract

import (
	"fmt"
	"strings"
	"testing"
)

func b91Encode(data []byte, alpha string) string {
	var out strings.Builder
	b, n := 0, 0
	for _, c := range data {
		b |= int(c) << n
		n += 8
		if n > 13 {
			v := b & 8191
			if v > 88 {
				b >>= 13
				n -= 13
			} else {
				v = b & 16383
				b >>= 14
				n -= 14
			}
			out.WriteByte(alpha[v%91])
			out.WriteByte(alpha[v/91])
		}
	}
	if n > 0 {
		out.WriteByte(alpha[b%91])
		if n > 7 || b > 90 {
			out.WriteByte(alpha[b/91])
		}
	}
	return out.String()
}

// A loader shaped like the PolinRider A10 builds: decoder a(), slicer b(),
// one blob, strings read as b(offset, length).
func TestBlob91Strings(t *testing.T) {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~'"
	parts := []string{"0x000000000000000000000000000000000000dEaD", "https://rpc.example/eth", "global"}
	var blob strings.Builder
	var calls []string
	for _, p := range parts {
		enc := b91Encode([]byte(p), alpha)
		calls = append(calls, fmt.Sprintf("b(0x%x,%d)", blob.Len(), len(enc)))
		blob.WriteString(enc)
	}
	esc := func(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) }
	src := `global.i='A10-*2955';function a(a){var c="` + esc(alpha) + `",d=""+(a||"");return d}` +
		`function b(b,d){return a(c.slice(b,b+d))}var c="` + esc(blob.String()) + `";` +
		`var w=` + calls[0] + `,r=[` + calls[1] + `];` + calls[2] + `;`
	got := blob91Strings(src)
	if strings.Join(got, "|") != strings.Join(parts, "|") {
		t.Fatalf("got %q", got)
	}
	ind := indicators(got)
	var kinds []string
	for _, i := range ind {
		kinds = append(kinds, i.Type+"="+i.Value)
	}
	if !strings.Contains(strings.Join(kinds, " "), "evm_address=0x000000000000000000000000000000000000dEaD") {
		t.Errorf("indicators %v", kinds)
	}
	if blob91Strings("function a(x){return x}var c='nothing here';") != nil {
		t.Error("plain script reported as a blob")
	}
}
