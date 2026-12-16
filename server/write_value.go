// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/ua"
)

// WriteValue writes value to the Value of the Variable nodeID for the
// session of the Method call in ctx, with the checks the Write service
// makes for that session (Part 4 §5.11.4): the AccessController
// (CheckWrite), the AccessRestrictions of the node, and the CurrentWrite
// bit of AccessLevel and UserAccessLevel (Part 3 §5.6.2), and the type of the
// value (Bad_TypeMismatch). A ValueWriter of
// the node takes the value as with Write. It lets a Method of a companion
// specification write what its caller asks for, such as the
// ConfigurationData of EstablishConnections (OPC 10000-81 §6.2.4.3.7),
// with the caller's rights instead of those of the server.
//
// It returns Bad_SessionIDInvalid outside a Method call with a session and
// Bad_NodeIDUnknown for a node the server does not have.
func (s *Server) WriteValue(ctx context.Context, nodeID *ua.NodeID, value *ua.Variant) ua.StatusCode {
	return s.updateValue(ctx, nodeID, func(func() *ua.Variant) (*ua.Variant, ua.StatusCode) { return value, ua.StatusOK }, false)
}

// UpdateValue is [Server.WriteValue] of what update returns for the current
// value of the Variable, nil when it has none. The checks come before update
// is called, and the value changes by no Write, WriteValue or UpdateValue
// between update and the write, so that a Method of a companion specification
// can write a part of a value, such as an element of an array, without undoing
// the write of another part. update must not change the value it gets, nor
// write to the Variable; a status that is not Good is returned and nothing is
// written. A ValueWriter of the node is called after update, which another
// write may precede. While update runs, a write of the Variable waits for it,
// and returns Bad_Timeout without a change once its context ends first; the
// requests of other sessions are served. The current value is for update
// alone: the checks do not tell that the caller may read it. ctx is that of
// the Method call, as for WriteValue: the server then serves other sessions
// while the call waits for a write of the Variable.
func (s *Server) UpdateValue(ctx context.Context, nodeID *ua.NodeID, update func(cur *ua.Variant) (*ua.Variant, ua.StatusCode)) ua.StatusCode {
	return s.updateValue(ctx, nodeID, func(cur func() *ua.Variant) (*ua.Variant, ua.StatusCode) { return update(cur()) }, true)
}

// updateValue is UpdateValue with an update that reads the value itself if
// reads is set.
func (s *Server) updateValue(ctx context.Context, nodeID *ua.NodeID, update func(cur func() *ua.Variant) (*ua.Variant, ua.StatusCode), reads bool) ua.StatusCode {
	caller, sess, ns, node, st := s.callerNode(ctx, nodeID)
	if st != ua.StatusOK {
		return st
	}
	// The write goes to node, the Variable the checks were made for, or
	// nowhere: not to another that took its NodeId meanwhile.
	bound := s.bindDecision(sess, ua.PermissionTypeWrite, nodeID)
	if n, ok := bound.node(0); ok && n != nil {
		node = n
	}
	st, done := s.checkWriteOf(ctx, caller, sess, node, nodeID)
	defer done()
	if st == ua.StatusOK {
		st = s.holdsUnlessDeleted(&bound, ua.PermissionTypeWrite)
	}
	if st != ua.StatusOK {
		return st
	}
	ns = bound.boundTo(ns, 0)
	w := node.ValueWriter()
	still := func() ua.StatusCode { return s.holdsUnlessDeleted(&bound, ua.PermissionTypeWrite) }
	dv, st := s.updateNodeValue(ctx, ns, node, nodeID, update, still, w == nil, reads)
	if w == nil || st != ua.StatusOK {
		return st
	}
	return s.callValueWriter(ctx, valueWriteJob{writer: w, write: &ValueWrite{Session: sess.handle(), NodeID: nodeID, Value: dv}})
}

// updateNodeValue returns the value update gives for that of node, and writes
// it when write is set. still tells whether the decision to write holds after
// update, which is application code, and after the wait for the lock of the
// Value (lockValue).
func (s *Server) updateNodeValue(ctx context.Context, ns NameSpace, node *Node, nodeID *ua.NodeID, update func(func() *ua.Variant) (*ua.Variant, ua.StatusCode), still func() ua.StatusCode, write, reads bool) (*ua.DataValue, ua.StatusCode) {
	read := reads || write || node.dataTypeOfValue()
	before, _, st := lockValue(ctx, ns, nodeID, node, read)
	if st != ua.StatusOK {
		return nil, st
	}
	defer node.valueMu.end()
	value, st := update(func() *ua.Variant {
		if cur := valueBefore(ns, nodeID, before); cur != nil && !isBad(cur.Status) {
			return cur.Value
		}
		return nil
	})
	if st == ua.StatusOK {
		st = still()
	}
	if st != ua.StatusOK {
		return nil, st
	}
	value, ok := s.writableValue(node, value, before)
	if !ok {
		return nil, ua.StatusBadTypeMismatch
	}
	dv := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: value}
	if write {
		st = setValue(ns, nodeID, stampWritten(dv, time.Now()), before)
	}
	return dv, st
}

// lockValue takes the reservation of the Value of node (valueMu), which a
// write of the Value holds from the read of the Value to its write, and
// returns where the write gets the Value before. The value function of the
// application is called before the reservation, without the locks of the
// server, when read is set: the Value it returns is that of the write, unless
// a write of the server replaced the function meanwhile. A Value of the server
// is read in the reservation, when the write needs it (valueOf.own,
// valueBefore). The reservation is waited for without the lock of the request,
// as it is held while the update of UpdateValue runs; the wait ends with
// ctx, and then Bad_Timeout is returned and nothing is reserved. relocked
// tells that the lock of the request was let go: the caller checks again what
// it decided.
func lockValue(ctx context.Context, ns NameSpace, nodeID *ua.NodeID, node *Node, read bool) (before valueOf, relocked bool, st ua.StatusCode) {
	asked := false
	for {
		if !node.valueMu.tryBegin() {
			var err error
			outside(ctx, func(context.Context) { err = node.valueMu.begin(ctx) })
			relocked = true
			if err != nil {
				return valueOf{}, relocked, ua.StatusBadTimeout
			}
		}
		if !read {
			return valueOf{own: true}, relocked, ua.StatusOK
		}
		space, _ := ownSpace(ns, nodeID)
		if _, app := node.valueFunc(); !app && space != nil {
			return valueOf{own: true}, relocked, ua.StatusOK
		}
		if asked {
			return before, relocked, ua.StatusOK
		}
		node.valueMu.end()
		outside(ctx, func(context.Context) { before = readBefore(ns, nodeID, node) })
		relocked, asked = true, true
	}
}

// readBefore calls the value function of node, a Variable nodeID of ns,
// without the locks of the server, for lockValue.
func readBefore(ns NameSpace, nodeID *ua.NodeID, node *Node) valueOf {
	space, _ := ownSpace(ns, nodeID)
	if space == nil {
		dv := ns.Attribute(nodeID, ua.AttributeIDValue)
		return valueOf{value: dv, read: dv, known: true}
	}
	val, _ := node.requestValueFunc()
	value := callValue(val)
	return valueOf{value: value, read: space.attributeWith(node, nodeID, ua.AttributeIDValue, valueOf{value: value, known: true}), known: true}
}

// valueBefore is the Value of nodeID in ns, as ns.Attribute gives it, for a
// write that gets it from before and holds the reservation of the Value: no
// value function of the application is called in it; one that the
// application set after lockValue gives none.
func valueBefore(ns NameSpace, nodeID *ua.NodeID, before valueOf) *ua.DataValue {
	if before.known {
		return before.read
	}
	if dv, ok := ownAttribute(ns, nodeID, ua.AttributeIDValue); ok {
		return dv
	}
	if space, _ := ownSpace(ns, nodeID); space == nil {
		return ns.Attribute(nodeID, ua.AttributeIDValue) // a NameSpace of the application
	}
	return nil
}

// setValue is ns.SetAttribute of the Value of id, with the Value before from
// before, as lockValue found it: no value function of the application is
// called.
func setValue(ns NameSpace, id *ua.NodeID, dv *ua.DataValue, before valueOf) ua.StatusCode {
	space, n := ownSpace(ns, id)
	if space == nil {
		return ns.SetAttribute(id, ua.AttributeIDValue, dv)
	}
	return space.setAttributeKnowing(n, id, ua.AttributeIDValue, dv, before)
}

// writeValueRange merges v into the range rng of the attribute attr of nodeID,
// whose Value before is, as lockValue found it, or as ns has it, calls merged,
// and writes the result when write is set and merged returns Good.
func writeValueRange(ns NameSpace, nodeID *ua.NodeID, attr ua.AttributeID, rng string, v *ua.Variant, before valueOf, merged func() ua.StatusCode, write bool) (*ua.Variant, ua.StatusCode) {
	m, st := mergeRange(ns, nodeID, attr, rng, v, func() *ua.DataValue { return valueBefore(ns, nodeID, before) })
	if st != ua.StatusOK {
		return nil, st
	}
	if st := merged(); st != ua.StatusOK {
		return nil, st
	}
	if write {
		st = setValue(ns, nodeID, stampWritten(&ua.DataValue{EncodingMask: ua.DataValueValue, Value: m}, time.Now()), before)
	}
	return m, st
}

// CheckWriteValue makes the checks of [Server.WriteValue] without a value: it
// returns Good if the session of the Method call in ctx may write the Value of
// the Variable nodeID. It lets a Method of a companion specification that acts
// on the value of a Variable in another way, such as ClearStoredVariables (OPC
// 10000-81 §6.4.6.4), do so with the rights of its caller.
func (s *Server) CheckWriteValue(ctx context.Context, nodeID *ua.NodeID) ua.StatusCode {
	caller, sess, _, node, st := s.callerNode(ctx, nodeID)
	if st != ua.StatusOK {
		return st
	}
	st, done := s.checkWriteOf(ctx, caller, sess, node, nodeID)
	done()
	return st
}

// checkWriteOf makes the checks of WriteValue that do not need the value. done
// tells the OperationGuards that the write is over.
func (s *Server) checkWriteOf(ctx context.Context, caller *MethodCaller, sess *session, node *Node, nodeID *ua.NodeID) (st ua.StatusCode, done func()) {
	st, done = s.checkWrite(ctx, sess, nodeID)
	if st != ua.StatusOK {
		return st, done
	}
	if st := accessRestrictionsFor(channelsec.FromContext(ctx, caller.SecurityMode), node); st != ua.StatusOK {
		return st, done
	}
	return node.AccessStatus(ua.AccessLevelTypeCurrentWrite), done
}

// ReadValue reads the Value of the Variable nodeID for the session of the
// Method call in ctx, with the checks the Read service makes for that
// session (Part 4 §5.11.2): the AccessController (CheckRead) and the access
// rules of the diagnostics and certificate nodes, the AccessRestrictions of
// the node, and the CurrentRead bit of AccessLevel and UserAccessLevel (Part
// 3 §5.6.2). It lets a Method of a companion specification compare what its
// caller supplies with a value, such as the Verify of OPC 10000-81 §6.4.3,
// with the caller's rights instead of those of the server, so that a caller
// cannot learn a value it may not read.
//
// It returns the DataValue and Good, or a Bad status: Bad_SessionIDInvalid
// outside a Method call with a session, Bad_NodeIDUnknown for a node the
// server does not have, or the status of the refused read.
func (s *Server) ReadValue(ctx context.Context, nodeID *ua.NodeID) (*ua.DataValue, ua.StatusCode) {
	caller, sess, ns, node, st := s.callerNode(ctx, nodeID)
	if st != ua.StatusOK {
		return nil, st
	}
	// The value is that of node, the Variable the checks were made for.
	bound := s.bindDecision(sess, ua.PermissionTypeRead, nodeID)
	if n, ok := bound.node(0); ok && n != nil {
		node = n
	}
	if st := s.checkRead(ctx, sess, nodeID); st != ua.StatusOK {
		return nil, st
	}
	if st := s.holdsUnlessDeleted(&bound, ua.PermissionTypeRead); st != ua.StatusOK {
		return nil, st
	}
	if st := accessRestrictionsFor(channelsec.FromContext(ctx, caller.SecurityMode), node); st != ua.StatusOK {
		return nil, st
	}
	dv := bound.boundTo(ns, 0).Attribute(nodeID, ua.AttributeIDValue)
	if dv == nil {
		return nil, ua.StatusBadAttributeIDInvalid
	}
	if dv.Status.Uint32()&0x80000000 != 0 {
		return nil, dv.Status
	}
	cp := *dv
	return &cp, ua.StatusOK
}

// callerNode returns the caller and session of the Method call in ctx and
// the namespace and node of nodeID.
func (s *Server) callerNode(ctx context.Context, nodeID *ua.NodeID) (*MethodCaller, *session, NameSpace, *Node, ua.StatusCode) {
	caller, ok := callerOf(ctx)
	if !ok || caller.SessionID == nil {
		return nil, nil, nil, nil, ua.StatusBadSessionIDInvalid
	}
	var sess *session
	for _, x := range s.sb.all() {
		if x.ID.Equal(caller.SessionID) {
			sess = x
			break
		}
	}
	if sess == nil {
		return nil, nil, nil, nil, ua.StatusBadSessionIDInvalid
	}
	if nodeID == nil {
		return nil, nil, nil, nil, ua.StatusBadNodeIDInvalid
	}
	ns, err := s.space(int(nodeID.Namespace()))
	if err != nil {
		return nil, nil, nil, nil, ua.StatusBadNodeIDUnknown
	}
	node := ns.Node(nodeID)
	if node == nil {
		return nil, nil, nil, nil, ua.StatusBadNodeIDUnknown
	}
	return caller, sess, ns, node, ua.StatusOK
}
