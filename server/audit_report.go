// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// ReportAuditEvent reports an audit event (Part 5 §6.4.3) of an application
// method, for example one of the AuditUpdateMethodEventType subtypes a
// companion specification defines, when auditing is on ([WithAuditing]); it
// returns whether the event was reported.
//
// The event goes to the event items of the Server object, of the notifiers
// given and of those above them ([Server.ReportEvent]). Like the audit events
// of the server itself, only the sessions an [EventAccessController] allows
// receive it. ReportAuditEvent sets what ev leaves unset: the fields of
// [BaseEvent] the server provides, the Severity (100), the SourceNode (the
// Server Object) and the AuditEventType fields ActionTimeStamp, ServerId, ClientAuditEntryId
// and ClientUserId, the last two from the [MethodCaller] of ctx. ev.Fields
// should carry Status and the fields of the event type. A subscription
// whose event queue is full is waited for a while (as for the events of
// conditions), so do not call it with a lock held that other calls need.
func (s *Server) ReportAuditEvent(ctx context.Context, ev *BaseEvent, notifiers ...*ua.NodeID) bool {
	s.securityReported(ctx, ev)
	if ev == nil || !s.auditing.Load() {
		return false
	}
	now := s.now()
	e := *ev
	e.audit = true
	if e.Severity == 0 {
		e.Severity = 100
	}
	if e.SourceNode == nil {
		// "SubTypes of AuditEventType may define the Node to assign to the
		// SourceNode Property, if not defined the SourceNode Property shall
		// be set to the Server Node" (Part 5 §6.4.3).
		e.SourceNode = ua.NewNumericNodeID(0, id.Server)
	}
	f := make(map[string]*ua.Variant, len(ev.Fields)+5)
	for k, v := range ev.Fields {
		f[k] = v
	}
	auditEntry := ""
	if caller, ok := callerOf(ctx); ok && caller != nil {
		auditEntry = caller.AuditEntryID
	}
	def := map[string]*ua.Variant{
		"ActionTimeStamp":    ua.MustVariant(now),
		"ServerId":           ua.MustVariant(s.cfg.applicationURI),
		"ClientAuditEntryId": ua.MustVariant(auditEntry),
		"ClientUserId":       ua.MustVariant(clientUserID(ctx)),
	}
	for k, v := range def {
		if f[k] == nil {
			f[k] = v
		}
	}
	e.Fields = f

	s.ReportEvent(&e, notifiers...)
	return true
}
