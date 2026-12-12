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
// write may precede. While update runs, a write of the Variable waits for it;
// the requests of other sessions are served. The current value is for update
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
	cur, _ := lockValue(ctx, ns, nodeID, node, read)
	defer node.valueMu.Unlock()
	before := func() *ua.DataValue { return cur }
	if !read {
		before = ownValue(ns, nodeID)
	}
	value, st := update(func() *ua.Variant {
		if cur != nil && !isBad(cur.Status) {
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

// lockValue takes the lock of the Value of node (valueMu), which a write of
// the Value holds from the read of the Value to its write, and returns the
// Value, as ns.Attribute gives it. The value function of the application is
// called before the lock, without the locks of the server: the Value it
// returns is that of the write, unless a write of the server replaced the
// function meanwhile. The lock is waited for without the lock of the request,
// as it is held while the update of UpdateValue runs. relocked tells that the
// lock of the request was let go: the caller checks again what it decided.
// Without read, it only takes the lock.
func lockValue(ctx context.Context, ns NameSpace, nodeID *ua.NodeID, node *Node, read bool) (cur *ua.DataValue, relocked bool) {
	asked := false
	for {
		if !node.valueMu.TryLock() {
			outside(ctx, func(context.Context) { node.valueMu.Lock() })
			relocked = true
		}
		if !read {
			return nil, relocked
		}
		if dv, ok := ownAttribute(ns, nodeID, ua.AttributeIDValue); ok {
			return dv, relocked
		}
		if asked {
			return cur, relocked
		}
		node.valueMu.Unlock()
		outside(ctx, func(context.Context) { cur = ns.Attribute(nodeID, ua.AttributeIDValue) })
		relocked, asked = true, true
	}
}

// ownValue returns the Value of id in ns when no value function of the
// application gives it, and nil when one does: for a write that did not read
// the Value before (lockValue), which calls none.
func ownValue(ns NameSpace, id *ua.NodeID) func() *ua.DataValue {
	return func() *ua.DataValue {
		dv, _ := ownAttribute(ns, id, ua.AttributeIDValue)
		return dv
	}
}

// setValue is ns.SetAttribute of the Value of id, which before returns as
// lockValue found it: no value function of the application is called.
func setValue(ns NameSpace, id *ua.NodeID, dv *ua.DataValue, before func() *ua.DataValue) ua.StatusCode {
	space, n := ownSpace(ns, id)
	if space == nil {
		return ns.SetAttribute(id, ua.AttributeIDValue, dv)
	}
	return space.setAttributeKnowing(n, id, ua.AttributeIDValue, dv, func() *ua.DataValue {
		if _, app := n.valueFunc(); app {
			return before()
		}
		return nil
	})
}

// writeValueRange merges v into the range rng of the attribute attr of nodeID,
// whose Value before returns, calls merged, and writes the result when write
// is set and merged returns Good.
func writeValueRange(ns NameSpace, nodeID *ua.NodeID, attr ua.AttributeID, rng string, v *ua.Variant, before func() *ua.DataValue, merged func() ua.StatusCode, write bool) (*ua.Variant, ua.StatusCode) {
	m, st := mergeRange(ns, nodeID, attr, rng, v, before)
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
	ns, err := s.Namespace(int(nodeID.Namespace()))
	if err != nil {
		return nil, nil, nil, nil, ua.StatusBadNodeIDUnknown
	}
	node := ns.Node(nodeID)
	if node == nil {
		return nil, nil, nil, nil, ua.StatusBadNodeIDUnknown
	}
	return caller, sess, ns, node, ua.StatusOK
}
