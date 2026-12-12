// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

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

// TestAuthorizersPanic: a ControlAuthorizer or CMAuthorizer that panics
// refuses the operation with Bad_InternalError, and the panic is logged.
func TestAuthorizersPanic(t *testing.T) {
	var logs strings.Builder
	log := slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(&logs, nil)})
	control := &Connections{log: callback.NewLogger(log), opts: ConnectionOptions{ControlAuthorizer: func(context.Context, ControlRequest) ua.StatusCode {
		panic("test: ControlAuthorizer panics")
	}}}
	require.Equal(t, ua.StatusBadInternalError, control.authorize(context.Background(), ControlRequest{}))
	cm := &ConnectionManager{log: callback.NewLogger(log), opts: ConnectionManagerOptions{Authorizer: func(context.Context, CMRequest) ua.StatusCode {
		panic("test: CMAuthorizer panics")
	}}}
	require.Equal(t, ua.StatusBadInternalError, cm.authorize(context.Background(), CMRequest{}))
	require.Contains(t, logs.String(), "the ControlAuthorizer panicked")
	require.Contains(t, logs.String(), "the CMAuthorizer panicked")
}
