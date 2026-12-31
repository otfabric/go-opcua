// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// What a service checks where it carries an operation out (the AccessLevel and
// UserAccessLevel, the WriteMask and UserWriteMask, the AccessRestrictions,
// whether the Node exists) comes after the decision points. The security
// observer is told of the result of both: an operation is not DecisionAllowed
// that the service refuses then.

type serviceCheckKey struct{}

// withServiceCheck returns ctx with the check that the service makes itself of
// the operation ctx is for. reportAllowed asks it, only with an observer; it
// changes no result. The function is called in the goroutine of the decision.
func (s *Server) withServiceCheck(ctx context.Context, check func() ua.StatusCode) context.Context {
	if s.secq == nil {
		return ctx
	}
	return context.WithValue(ctx, serviceCheckKey{}, check)
}

// serviceCheck returns the result of the check of ctx, StatusOK without one.
func serviceCheck(ctx context.Context) ua.StatusCode {
	if check, ok := ctx.Value(serviceCheckKey{}).(func() ua.StatusCode); ok {
		return check()
	}
	return ua.StatusOK
}

// readStatus is readMandated and the UserAccessLevel.
func (s *Server) readStatus(sc *uasc.SecureChannel, rv *ua.ReadValueID) ua.StatusCode {
	if st := s.readMandated(sc, rv); st != ua.StatusOK || rv.AttributeID != ua.AttributeIDValue {
		return st
	}
	if n, _ := s.mandatedNode(rv.NodeID); n != nil {
		return n.AccessStatus(ua.AccessLevelTypeCurrentRead)
	}
	return ua.StatusOK
}

// monitorStatus is readStatus for a data item, whose channel may be gone.
func (s *Server) monitorStatus(sc *uasc.SecureChannel, sess *session, rv *ua.ReadValueID) ua.StatusCode {
	if st := s.monitorMandated(sc, sess, rv); st != ua.StatusOK || rv.AttributeID != ua.AttributeIDValue {
		return st
	}
	if n, _ := s.mandatedNode(rv.NodeID); n != nil {
		return n.AccessStatus(ua.AccessLevelTypeCurrentRead)
	}
	return ua.StatusOK
}

// writeStatus is writeMandated and the UserAccessLevel or UserWriteMask.
func (s *Server) writeStatus(sc *uasc.SecureChannel, wv *ua.WriteValue) ua.StatusCode {
	if st := s.writeMandated(sc, wv); st != ua.StatusOK {
		return st
	}
	n, _ := s.mandatedNode(wv.NodeID)
	if n == nil {
		return ua.StatusOK
	}
	if wv.AttributeID == ua.AttributeIDValue {
		return n.AccessStatus(ua.AccessLevelTypeCurrentWrite)
	}
	ns, err := s.space(int(wv.NodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	if user, st := writeMaskOf(ns, wv.NodeID, ua.AttributeIDUserWriteMask); st == ua.StatusOK && user&uint32(attributeWriteBits[wv.AttributeID]) == 0 {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// historyStatus is historyMandated and the UserAccessLevel.
func (s *Server) historyStatus(sc *uasc.SecureChannel, nodeID *ua.NodeID, write bool) ua.StatusCode {
	if st := s.historyMandated(sc, nodeID, write); st != ua.StatusOK {
		return st
	}
	if n := s.Node(nodeID); n != nil {
		return historyAccessStatus(n, write)
	}
	return ua.StatusOK
}

// browseStatus is what browsing node over sc gives every user.
func (s *Server) browseStatus(sc *uasc.SecureChannel, node *ua.NodeID) ua.StatusCode {
	n, st := s.mandatedNode(node)
	if n == nil {
		return st
	}
	return s.checkAccessRestrictionsForBrowse(sc, n)
}
