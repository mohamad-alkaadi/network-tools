// Package data holds the embedded lookup tables and benchmark dictionary.
// Regenerate with: go run ./cmd/genassets
package data

import (
	_ "embed"
	"strings"
	"time"
)

//go:embed oui.bin
var OUI []byte

//go:embed asn.bin
var ASN []byte

//go:embed benchmarks.json
var Benchmarks []byte

//go:embed built.txt
var built string

// Built is when the embedded oui.bin and asn.bin were generated. Downloaded
// tables are preferred only if they are newer.
func Built() time.Time {
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(built))
	return t
}
