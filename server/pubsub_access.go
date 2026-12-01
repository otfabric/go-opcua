// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/extobj"
	"github.com/otfabric/go-opcua/ua"
)

// pubsubConfigMethods are the methods of the PubSub configuration model
// (Part 14 §9.1) that namespace 0 declares without RolePermissions. They
// receive the RolePermissions of PublishSubscribe.AddConnection, which the
// standard NodeSet grants to ConfigureAdmin, so that all of
// them are restricted alike.
var pubsubConfigMethods = []uint32{
	id.PubSubStatusTypeEnable,
	id.PubSubStatusTypeDisable,
	id.PubSubDiagnosticsTypeReset,
	id.DataSetFolderTypeAddPublishedDataItems,
	id.DataSetFolderTypeAddPublishedDataItemsTemplate,
	id.DataSetFolderTypeRemovePublishedDataSet,
	id.PubSubConnectionTypeAddWriterGroup,
	id.PubSubConnectionTypeAddReaderGroup,
	id.PubSubConnectionTypeRemoveGroup,
	id.WriterGroupTypeAddDataSetWriter,
	id.WriterGroupTypeRemoveDataSetWriter,
	id.ReaderGroupTypeAddDataSetReader,
	id.ReaderGroupTypeRemoveDataSetReader,
	id.PublishSubscribePubSubConfigurationOpen,
	id.PublishSubscribePubSubConfigurationClose,
	id.PublishSubscribePubSubConfigurationRead,
	id.PublishSubscribePubSubConfigurationWrite,
	id.PublishSubscribePubSubConfigurationGetPosition,
	id.PublishSubscribePubSubConfigurationSetPosition,
	id.PublishSubscribePubSubConfigurationReserveIDs,
	id.PublishSubscribePubSubConfigurationCloseAndUpdate,
}

// restrictPubSubMethods gives the PubSub configuration methods without
// RolePermissions those of AddConnection.
func (s *Server) restrictPubSubMethods() {
	def, ok := DefaultNodePermissions[id.PublishSubscribeAddConnection]
	if !ok || len(def.RolePermissions) == 0 {
		return
	}
	for _, mid := range pubsubConfigMethods {
		n := s.ownNode(mid)
		if n == nil {
			continue
		}
		n.mu.Lock()
		if len(n.rolePermissions) == 0 {
			perms := make([]*ua.RolePermissionType, len(def.RolePermissions))
			for i := range def.RolePermissions {
				rp := def.RolePermissions[i]
				perms[i] = &rp
			}
			n.rolePermissions = perms
			n.setMinimum()
		}
		n.mu.Unlock()
	}
}

// callerSession returns the session of a configuration method call, nil
// when the configuration does not come from a client.
func (m *pubsubModel) callerSession(ctx context.Context) (*session, bool) {
	c, ok := MethodCallerFromContext(ctx)
	if !ok || c.SessionID == nil {
		return nil, false
	}
	for _, s := range m.s.sb.all() {
		if s.ID.Equal(c.SessionID) {
			return s, true
		}
	}
	return nil, true
}

// checkConnectionTargets is checkReaderTargets for the readers of
// connections.
func (m *pubsubModel) checkConnectionTargets(ctx context.Context, conns ...*ua.PubSubConnectionDataType) ua.StatusCode {
	for _, c := range conns {
		if c == nil {
			continue
		}
		if st := m.checkGroupTargets(ctx, c.ReaderGroups...); st != ua.StatusOK {
			return st
		}
	}
	return ua.StatusOK
}

// checkGroupTargets is checkReaderTargets for the readers of reader groups.
func (m *pubsubModel) checkGroupTargets(ctx context.Context, groups ...*ua.ReaderGroupDataType) ua.StatusCode {
	for _, g := range groups {
		if g == nil {
			continue
		}
		if st := m.checkReaderTargets(ctx, g.DataSetReaders...); st != ua.StatusOK {
			return st
		}
	}
	return ua.StatusOK
}

// checkReaderTargets authorizes the TargetVariables of readers a client
// configures: the runtime writes them with the authority of the server, so
// the configuring session must be allowed to write each target as with the
// Write service. The Value needs CheckWrite of the AccessController and the
// CurrentWrite bit of AccessLevel / UserAccessLevel (Part 3 §5.6.2); any other
// Attribute needs its own permission (Part 3 §8.55, AttributeAccessController)
// and its WriteMask / UserWriteMask bit (Part 3 §5.2.7, §5.2.8). A target that does not exist is checked with the
// defaults of its namespace; until it exists the writes of the runtime fail with
// Bad_NodeIdUnknown.
func (m *pubsubModel) checkReaderTargets(ctx context.Context, readers ...*ua.DataSetReaderDataType) ua.StatusCode {
	sess, client := m.callerSession(ctx)
	if !client {
		return ua.StatusOK
	}
	for _, r := range readers {
		if r == nil || r.SubscribedDataSet == nil {
			continue
		}
		tv, ok := r.SubscribedDataSet.Value.(*ua.TargetVariablesDataType)
		if !ok || tv == nil {
			continue
		}
		for _, t := range tv.TargetVariables {
			if st := m.s.checkTargetWrite(ctx, sess, t); st != ua.StatusOK {
				return st
			}
		}
	}
	return ua.StatusOK
}

// checkTargetWrite authorizes one target of a reader for sess.
func (s *Server) checkTargetWrite(ctx context.Context, sess *session, t *ua.FieldTargetDataType) ua.StatusCode {
	if t == nil || t.TargetNodeID == nil {
		return ua.StatusOK
	}
	// An authorization of later writes, not a write: no operation is
	// active.
	attr := attributeOrValue(t.AttributeID)
	st, done := s.checkWriteAttribute(ctx, sess, t.TargetNodeID, attr)
	done()
	if st != ua.StatusOK {
		return st
	}
	if st := s.checkCallerRestrictions(ctx, t.TargetNodeID); st != ua.StatusOK {
		return st
	}
	n := s.Node(t.TargetNodeID)
	if n == nil {
		return s.checkAbsentNode(ctx, sess, t.TargetNodeID, writePermission(attr))
	}
	if attr == ua.AttributeIDValue {
		return n.AccessStatus(ua.AccessLevelTypeCurrentWrite)
	}
	ns, err := s.Namespace(int(t.TargetNodeID.Namespace()))
	if err != nil {
		return ua.StatusBadNodeIDUnknown
	}
	return attributeWritable(ns, t.TargetNodeID, attr)
}

// attributeOrValue is the Attribute of a published or target variable: the
// runtime takes 0, which is none, as the Value.
func attributeOrValue(attr ua.AttributeID) ua.AttributeID {
	if attr == 0 {
		return ua.AttributeIDValue
	}
	return attr
}

// attributeWritable is checkAttributeWrite without the value: the WriteMask
// rules of a non-Value Attribute. checkAttributeWrite checks the type of
// the value last, so a type mismatch of the missing value means writable.
func attributeWritable(ns NameSpace, nid *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	st := checkAttributeWrite(ns, nid, attr, nil)
	if st == ua.StatusBadTypeMismatch {
		return ua.StatusOK
	}
	return st
}

// checkPublishedRead authorizes a published variable a client configures:
// the runtime reads it with the authority of the server, so the session
// must be allowed to read the Attribute of it as with the Read service
// (CheckRead of the AccessController, or its AttributeAccessController).
func (m *pubsubModel) checkPublishedRead(ctx context.Context, v *ua.PublishedVariableDataType) ua.StatusCode {
	sess, client := m.callerSession(ctx)
	if !client || v == nil || v.PublishedVariable == nil {
		return ua.StatusOK
	}
	attr := attributeOrValue(v.AttributeID)
	if st := m.s.checkReadAttribute(ctx, sess, v.PublishedVariable, attr); st != ua.StatusOK {
		return st
	}
	if st := m.s.checkAbsentNode(ctx, sess, v.PublishedVariable, readPermission(attr)); st != ua.StatusOK {
		return st
	}
	return m.s.checkCallerRestrictions(ctx, v.PublishedVariable)
}

// checkAbsentNode authorizes the later access to a node that does not exist: the
// DefaultRolePermissions and DefaultAccessRestrictions of its namespace apply to
// the node once it exists (Part 3 §4.9.3, §5.2.11), unless it has its own, which
// are not known. One that exists is authorized as by the services.
func (s *Server) checkAbsentNode(ctx context.Context, sess *session, nid *ua.NodeID, required ua.PermissionType) ua.StatusCode {
	if nid == nil {
		return ua.StatusOK
	}
	d := s.namespaceDefaults(nid.Namespace())
	if d == nil || s.Node(nid) != nil {
		return ua.StatusOK
	}
	// A namespace of the application may have nodes that are no Node.
	if ns, err := s.Namespace(int(nid.Namespace())); err == nil {
		if dv := ns.Attribute(nid, ua.AttributeIDNodeID); dv != nil && !isBad(dv.Status) {
			return ua.StatusOK
		}
	}
	if d.RolePermissions != nil && !grants(sess, d.RolePermissions, required) {
		return ua.StatusBadUserAccessDenied
	}
	if d.HasAccessRestrictions {
		return restrictionsMet(d.AccessRestrictions, callerSecurity(ctx))
	}
	return ua.StatusOK
}

// checkCallerRestrictions checks the AccessRestrictions of the node nid (Part 3
// §8.56) against the channel of the Method call of ctx.
func (s *Server) checkCallerRestrictions(ctx context.Context, nid *ua.NodeID) ua.StatusCode {
	n := s.Node(nid)
	if n == nil {
		return ua.StatusOK
	}
	return accessRestrictionsFor(callerSecurity(ctx), n)
}

// callerSecurity is the security of the channel of the Method call of ctx.
func callerSecurity(ctx context.Context) channelsec.Security {
	mode := ua.MessageSecurityModeNone
	if c, ok := MethodCallerFromContext(ctx); ok {
		mode = c.SecurityMode
	}
	return channelsec.FromContext(ctx, mode)
}

// checkPublishedDataSet authorizes a PublishedDataSet that a client configures:
// "The user has not the rights to access the element" (Part 14 §9.1.3.7.6). The
// session must be allowed to read each published variable, to receive the events
// of PublishedEvents and to call the Methods of a PublishedActionMethod, which
// the runtime does with the authority of the server.
func (m *pubsubModel) checkPublishedDataSet(ctx context.Context, d *ua.PublishedDataSetDataType) ua.StatusCode {
	sess, client := m.callerSession(ctx)
	if !client || extobj.Absent(d.DataSetSource) {
		return ua.StatusOK
	}
	// A source of another type is refused by the runtime.
	switch src := d.DataSetSource.Value.(type) {
	case *ua.PublishedDataItemsDataType:
		for _, v := range src.PublishedData {
			if st := m.checkPublishedRead(ctx, v); st != ua.StatusOK {
				return st
			}
		}
	case *ua.PublishedEventsDataType:
		return m.s.checkPublishedEvents(ctx, sess, src)
	case *ua.PublishedActionMethodDataType:
		for _, a := range src.ActionMethods {
			if a == nil || a.MethodID == nil {
				continue
			}
			if st := m.s.mayCall(ctx, sess, a.ObjectID, a.MethodID); st != ua.StatusOK {
				return st
			}
			for _, nid := range []*ua.NodeID{a.ObjectID, a.MethodID} {
				if st := m.s.checkAbsentNode(ctx, sess, nid, ua.PermissionTypeCall); st != ua.StatusOK {
					return st
				}
			}
		}
	}
	return ua.StatusOK
}

// checkWriters checks with authorize the PublishedDataSets of sets that
// DataSetWriters publish: a writer added to one that others configured gives its
// messages, or the Actions it takes, to those whom its group reaches. One that
// is not in sets is refused by the runtime.
func checkWriters(authorize func(*ua.PublishedDataSetDataType) ua.StatusCode, sets []*ua.PublishedDataSetDataType, ws ...*ua.DataSetWriterDataType) ua.StatusCode {
	for _, w := range ws {
		if w == nil || w.DataSetName == "" {
			continue
		}
		for _, d := range sets {
			if d != nil && d.Name == w.DataSetName {
				if st := authorize(d); st != ua.StatusOK {
					return st
				}
			}
		}
	}
	return ua.StatusOK
}

// checkGroupWriters authorizes the DataSetWriters that a client configures with
// one of the Methods that add them: "The Session user does not have rights to
// create the DataSetWriter" (Part 14 §9.1.6.4), as for an element of
// CloseAndUpdate (§9.1.3.7.6).
func (m *pubsubModel) checkGroupWriters(ctx context.Context, groups ...*ua.WriterGroupDataType) ua.StatusCode {
	if _, client := m.callerSession(ctx); !client {
		return ua.StatusOK
	}
	sets := m.rt.Configuration().PublishedDataSets
	authorize := func(d *ua.PublishedDataSetDataType) ua.StatusCode { return m.checkPublishedDataSet(ctx, d) }
	for _, g := range groups {
		if g == nil {
			continue
		}
		if st := checkWriters(authorize, sets, g.DataSetWriters...); st != ua.StatusOK {
			return st
		}
	}
	return ua.StatusOK
}

// checkPublishedEvents authorizes the PublishedEvents that sess configures: the
// events of the notifier, as those of a Subscription, and of every EventType that
// the filter lets through (Part 3 §8.55, ReceiveEvents). The server does not know the SourceNodes of the events
// to come; the notifier stands for them. The EventTypes of audit events are for
// those whom the RolePermissions of the types grant ReceiveEvents, whichever the
// AccessController: "the ability to subscribe for Audit Events is restricted to
// appropriate users and/or applications" (Part 2 §4.14.1).
func (s *Server) checkPublishedEvents(ctx context.Context, sess *session, ev *ua.PublishedEventsDataType) ua.StatusCode {
	if st := s.diag.checkRead(sess, ev.EventNotifier); st != ua.StatusOK {
		return st
	}
	if st := s.checkCallerRestrictions(ctx, ev.EventNotifier); st != ua.StatusOK {
		return st
	}
	base := eventTypeOf(ev.Filter, 0)
	if base == nil {
		base = ua.NewNumericNodeID(0, id.BaseEventType)
	}
	for _, t := range append(getSubRefs(s, base), base) {
		if s.isAuditEventType(t) && s.checkReceiveAudit(sess, t) != ua.StatusOK ||
			!s.mayReceiveEvent(ctx, sess, callerSecurity(ctx), t, ev.EventNotifier, false) {
			return ua.StatusBadUserAccessDenied
		}
	}
	return ua.StatusOK
}

// eventTypeOf returns an EventType that every event that passes the element i of
// where is of: that of an OfType, also one that an And has. It is nil if there
// is none.
func eventTypeOf(where *ua.ContentFilter, i uint32) *ua.NodeID {
	if where == nil || int(i) >= len(where.Elements) || where.Elements[i] == nil {
		return nil
	}
	el := where.Elements[i]
	ops := el.FilterOperands
	switch {
	case el.FilterOperator == ua.FilterOperatorOfType && len(ops) == 1 && ops[0] != nil:
		if lit, ok := operandConcrete(ops[0]).(*ua.LiteralOperand); ok {
			return nodeIDOperand(lit.Value)
		}
	case el.FilterOperator == ua.FilterOperatorAnd && len(ops) == 2:
		for _, op := range ops {
			if op == nil {
				continue
			}
			// "The index ... shall be greater than the element index": no loops.
			if e, ok := operandConcrete(op).(*ua.ElementOperand); ok && e != nil && e.Index > i {
				if t := eventTypeOf(where, e.Index); t != nil {
					return t
				}
			}
		}
	}
	return nil
}
