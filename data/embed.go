// Package data holds the embedded lookup tables and benchmark dictionary.
// Regenerate with: go run ./cmd/genassets
package data

import _ "embed"

//go:embed oui.bin
var OUI []byte

//go:embed asn.bin
var ASN []byte

//go:embed benchmarks.json
var Benchmarks []byte
