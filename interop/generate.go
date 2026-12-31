// SPDX-License-Identifier: MIT

// Package interop contains peer interoperability tests and the coverage ledger
// for go-opcua against opcua-interop adapter images.
package interop

//go:generate go run ../internal/cmd/render-interop-coverage
//go:generate go run ../internal/cmd/render-interop-coverage -summary -write-gaps=interop/GAPS.md
//go:generate go run ../internal/cmd/render-interop-coverage -write-status=docs/FEATURE-STATUS.md
