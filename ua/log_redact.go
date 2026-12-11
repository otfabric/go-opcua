// SPDX-License-Identifier: MIT

package ua

import "github.com/otfabric/go-opcua/internal/callback"

// The identity tokens hold credentials (Part 4 §7.41): the library's loggers
// never retain them.
func init() {
	callback.Redact(func(v any) bool {
		switch v.(type) {
		case *UserNameIdentityToken, UserNameIdentityToken, *IssuedIdentityToken, IssuedIdentityToken:
			return true
		}
		return false
	})
}
