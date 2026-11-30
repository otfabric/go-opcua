// SPDX-License-Identifier: MIT

package gds

import "testing"

// FuzzParseName: no subject name panics, and one that parses can be encoded.
func FuzzParseName(f *testing.F) {
	for _, s := range []string{"CN=App/O=Company", "CN=App, O=Company", "/CN=App/DC=host", "CN", "=x", "CN=a/X=b", ""} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		if n, err := parseName(s); err == nil {
			_ = n.ToRDNSequence().String()
		}
	})
}
