// SPDX-License-Identifier: MIT

package server

import "testing"

// FuzzParseSubjectName: no SubjectName of CreateSigningRequest or
// CreateSelfSignedCertificate (Part 12 §7.10.6, §7.10.10) panics, and one that
// is accepted has no empty value.
func FuzzParseSubjectName(f *testing.F) {
	for _, s := range []string{"CN=App/O=Company", "CN=App, O=\"Company\"", "/CN=App/DC=host/C=NL", "CN=", "CN", "=x", "CN=a/X=b", "", "/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := parseSubjectName(s)
		if err != nil {
			return
		}
		rdns := n.ToRDNSequence()
		if len(rdns) == 0 {
			t.Fatalf("%q has no attribute", s)
		}
		for _, set := range rdns {
			for _, a := range set {
				if a.Value == "" {
					t.Fatalf("%q has an empty %v", s, a.Type)
				}
			}
		}
	})
}
