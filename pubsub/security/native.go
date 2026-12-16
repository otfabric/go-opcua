// SPDX-License-Identifier: MIT

package security

import "github.com/otfabric/go-opcua/internal/keysrc"

// The KeySources of the package run only library code unless a clock or a
// random source of the application was given, or a KeyRing has a Policy of
// the application.
func init() {
	keysrc.Register(func(r *KeyRing) bool { _, lib := r.policy.(*ctrPolicy); return r.native && lib })
	keysrc.Register(func(s *serviceSource) bool { return s.ks.native })
}
