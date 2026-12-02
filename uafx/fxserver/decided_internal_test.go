// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestDecided: StatusOK allows, a Bad code refuses with that code, and every
// other code refuses with Bad_UserAccessDenied.
func TestDecided(t *testing.T) {
	for in, want := range map[ua.StatusCode]ua.StatusCode{
		ua.StatusOK:                          ua.StatusOK,
		ua.StatusBadLocked:                   ua.StatusBadLocked,
		ua.StatusBadUserAccessDenied:         ua.StatusBadUserAccessDenied,
		ua.StatusGoodCompletesAsynchronously: ua.StatusBadUserAccessDenied,
		ua.StatusGoodNoData:                  ua.StatusBadUserAccessDenied,
		ua.StatusUncertain:                   ua.StatusBadUserAccessDenied,
	} {
		require.Equal(t, want, decided(in), in)
	}
}

// TestAuthorizersNotBad: a ControlAuthorizer or CMAuthorizer that answers a
// code that is neither StatusOK nor Bad refuses the operation.
func TestAuthorizersNotBad(t *testing.T) {
	control := &Connections{opts: ConnectionOptions{ControlAuthorizer: func(context.Context, ControlRequest) ua.StatusCode {
		return ua.StatusGoodNoData
	}}}
	require.Equal(t, ua.StatusBadUserAccessDenied, control.authorize(context.Background(), ControlRequest{}))
	cm := &ConnectionManager{opts: ConnectionManagerOptions{Authorizer: func(context.Context, CMRequest) ua.StatusCode {
		return ua.StatusUncertain
	}}}
	require.Equal(t, ua.StatusBadUserAccessDenied, cm.authorize(context.Background(), CMRequest{}))
}
