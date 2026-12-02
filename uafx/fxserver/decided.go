// SPDX-License-Identifier: MIT

package fxserver

import "github.com/otfabric/go-opcua/ua"

// decided is the result of a [ControlAuthorizer] or [CMAuthorizer]: StatusOK
// allows the operation, a Bad code refuses it with that code, and another code,
// a Good or Uncertain one that is not StatusOK, refuses it with
// Bad_UserAccessDenied, so that an operation that is not carried out is not
// reported as one that succeeded.
func decided(sc ua.StatusCode) ua.StatusCode {
	if sc == ua.StatusOK || sc&0x80000000 != 0 {
		return sc
	}
	return ua.StatusBadUserAccessDenied
}
