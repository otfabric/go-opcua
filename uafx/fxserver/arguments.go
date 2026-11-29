// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"

	"github.com/otfabric/go-opcua/di/dimethod"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// input is the Input of a contract.
type input interface{ Unpack([]*ua.Variant) error }

// noInput is the Input of a contract without input arguments.
type noInput struct{ m *uamethod.Method }

// Unpack checks that there are no arguments.
func (n noInput) Unpack(args []*ua.Variant) error { return n.m.UnpackArguments(false, args) }

// unpack sets in, the Input of the contract m, from the input arguments args
// of a call. An empty Variant is the null value of an argument that has one
// (OPC 10000-6 §5.1.9), as it is for the Call service. An argument the
// contract refuses is Bad_InvalidArgument with its inputArgumentResult (OPC
// 10000-4 §5.12.2.4, Tables 61 and 62): the Call service checked the
// built-in type and whether there is an array, the contract checks its
// dimensions too.
func unpack(ctx context.Context, m *uamethod.Method, args []*ua.Variant, in input) ua.StatusCode {
	if err := in.Unpack(m.NullArguments(false, args)); err != nil {
		return server.ArgumentStatus(ctx, err)
	}
	return ua.StatusOK
}

// lockMethod is a Method of LockingServicesType (OPC 10000-100 §7.5 to §7.8):
// its contract, its Input and the output arguments for its status.
type lockMethod struct {
	*uamethod.Method
	in  func() input
	out func(st int32) []*ua.Variant
}

// The Methods of a Lock. The Context of InitLock, "context information about
// the current activity going on in the Client" (§7.5, Table 68), is checked
// and not used.
var (
	initLock = lockMethod{dimethod.LockingServicesTypeInitLock,
		func() input { return new(dimethod.LockingServicesTypeInitLockInput) },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeInitLockOutput{InitLockStatus: st}).Pack()
		}}
	renewLock = lockMethod{dimethod.LockingServicesTypeRenewLock,
		func() input { return noInput{dimethod.LockingServicesTypeRenewLock} },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeRenewLockOutput{RenewLockStatus: st}).Pack()
		}}
	exitLock = lockMethod{dimethod.LockingServicesTypeExitLock,
		func() input { return noInput{dimethod.LockingServicesTypeExitLock} },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeExitLockOutput{ExitLockStatus: st}).Pack()
		}}
	breakLock = lockMethod{dimethod.LockingServicesTypeBreakLock,
		func() input { return noInput{dimethod.LockingServicesTypeBreakLock} },
		func(st int32) []*ua.Variant {
			return (&dimethod.LockingServicesTypeBreakLockOutput{BreakLockStatus: st}).Pack()
		}}
)

// handler serves m with f, which returns the status of the Lock (0 is OK)
// and the StatusCode of the call.
func (m lockMethod) handler(f func(ctx context.Context) (int32, ua.StatusCode)) server.MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if sc := unpack(ctx, m.Method, args, m.in()); sc != ua.StatusOK {
			return nil, sc
		}
		st, sc := f(ctx)
		if sc != ua.StatusOK {
			return nil, sc
		}
		return m.out(st), ua.StatusOK
	}
}
