// SPDX-License-Identifier: MIT

// Package typereg tells when a Go type is registered for an ExtensionObject
// (ua.RegisterExtensionObject), for those that keep what they found out about
// the registered types.
package typereg

import "sync/atomic"

// Generation counts the registrations.
var Generation atomic.Uint64
