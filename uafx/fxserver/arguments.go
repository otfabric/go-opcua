// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"

	"github.com/otfabric/go-opcua/di/dimethod"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// noInput is the Input of a contract without input arguments.
type noInput struct{ m *uamethod.Method }

// Pack returns no arguments.
func (n noInput) Pack() []*ua.Variant { return nil }

// Unpack checks that there are no arguments.
func (n noInput) Unpack(args []*ua.Variant) error { return n.m.UnpackArguments(false, args) }

// lockMethod is a Method of LockingServicesType (OPC 10000-100 §7.5 to §7.8):
// its contract, its Input and the output arguments for its status.
type lockMethod struct {
	*uamethod.Method
	in  func() methodargs.Input
	out func(st int32) []*ua.Variant
}

// The Methods of a Lock. The Context of InitLock, "context information about
// the current activity going on in the Client" (§7.5, Table 68), is checked
// and not used.
var (
	initLock = lockMethod{dimethod.LockingServicesTypeInitLock,
		func() methodargs.Input { return new(dimethod.LockingServicesTypeInitLockInput) },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeInitLockOutput{InitLockStatus: st}).Pack()
		}}
	renewLock = lockMethod{dimethod.LockingServicesTypeRenewLock,
		func() methodargs.Input { return noInput{dimethod.LockingServicesTypeRenewLock} },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeRenewLockOutput{RenewLockStatus: st}).Pack()
		}}
	exitLock = lockMethod{dimethod.LockingServicesTypeExitLock,
		func() methodargs.Input { return noInput{dimethod.LockingServicesTypeExitLock} },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeExitLockOutput{ExitLockStatus: st}).Pack()
		}}
	breakLock = lockMethod{dimethod.LockingServicesTypeBreakLock,
		func() methodargs.Input { return noInput{dimethod.LockingServicesTypeBreakLock} },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeBreakLockOutput{BreakLockStatus: st}).Pack()
		}}
)

// handler serves m with f, which returns the status of the Lock (0 is OK)
// and the StatusCode of the call.
func (m lockMethod) handler(f func(ctx context.Context) (int32, ua.StatusCode)) server.MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if sc := methodargs.Unpack(ctx, m.Method, args, m.in()); sc != ua.StatusOK {
			return nil, sc
		}
		st, sc := f(ctx)
		if sc != ua.StatusOK {
			return nil, sc
		}
		return m.out(st), ua.StatusOK
	}
}
