// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"fmt"
	"maps"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
)

// Log returns the ConnectionManagerLog (Part 81 §6.7.2), nil without
// ConnectionManagerOptions.Log. The application may add its own records
// ("LogObject records can also be generated without the generation of an
// Event", §6.7.2).
func (c *ConnectionManager) Log() *Log { return c.records }

// addLog adds the ConnectionManagerLog of opts.Log.
func (c *ConnectionManager) addLog() error {
	st, err := openLogStore(c.opts.Log, "cmlog", c.srv, c.log, c.m.Options().Store)
	if err != nil {
		return err
	}
	l := newLog(*c.opts.Log)
	added, err := logNodes(c.srv, c.id, qn(c.ns.CM, "ConnectionManagerLog"), "cm.ConnectionManagerLog", l, c.ns.ConnectionAdmin())
	c.nodes = append(c.nodes, added...)
	if err != nil {
		return err
	}
	st.attach(l, c.id)
	c.records, c.logs = l, st
	return nil
}

// logMethod records a call of EditConnectionConfigurationSets or
// ProcessConnectionConfigurationSets: "a LogRecord for each
// ConnectionConfigurationSet in the invocation of this Method", SourceNode
// the set, SourceName the ApplicationUri of the client, and a Message with
// "ConnectionManager/EditConnection", or "ConnectionManager/ProcessConnection"
// and the Action (§6.7.4, §6.7.5). A call that names no set, or whose
// arguments are wrong, is one record with SourceNode the ConnectionManager
// (§6.7.2: "LogRecords for all calls"). The StatusCodeId of the call or the
// set is AdditionalData (§8.4), with the ErrorCode of BaseLogEventType (OPC
// 10000-26 §6.3) when it is not Good.
//
// Library interpretation: the sets are those this ConnectionManager has, each
// recorded once for each result of it, and the elements that name none are one
// record with SourceNode the ConnectionManager, so that the records of a call
// are no more than its sets whatever it names. named are the sets as they were
// before the call (setNodes), nil for an element that is none.
func (c *ConnectionManager) logMethod(ctx context.Context, tag, action string, named []*ua.NodeID, results []ua.StatusCode, sc ua.StatusCode) {
	l := c.records
	if l == nil {
		return
	}
	mc, _ := server.MethodCallerFromContext(ctx)
	var client string
	if mc != nil {
		client = mc.ClientApplicationURI
	}
	add := func(src *ua.NodeID, what string, sc ua.StatusCode) {
		data := []*ua.NameValuePair{nv("StatusCodeId", sc)}
		if sc != ua.StatusGood {
			data = append(data, nv("ErrorCode", sc))
		}
		l.Add(ua.LogRecord{
			Severity:       severityOf(sc),
			EventType:      ua.NewNumericNodeID(c.ns.Data, fxdataid.AuditUpdateMethodResultEventType),
			SourceNode:     src,
			SourceName:     client,
			Message:        ua.NewLocalizedText(fmt.Sprintf("%s %s%s: %s", tag, action, what, sc.Error())),
			TraceContext:   l.traceOf(mc),
			AdditionalData: data,
		})
	}
	if len(results) == 0 {
		add(c.id, "", sc)
		return
	}
	type outcome struct {
		set string
		sc  ua.StatusCode
	}
	seen := map[outcome]bool{}
	for i, n := range named {
		src, what, o := n, fmt.Sprintf(" of %v", n), outcome{n.String(), results[i]}
		if n == nil {
			src, what, o = c.id, " of no ConnectionConfigurationSet", outcome{}
		}
		if !seen[o] {
			seen[o] = true
			add(src, what, results[i])
		}
	}
}

// setNodes returns the NodeIds of the sets nodes name, nil for a node that is
// no set of the ConnectionManager.
func (c *ConnectionManager) setNodes(nodes []*ua.NodeID) []*ua.NodeID {
	out := make([]*ua.NodeID, len(nodes))
	for i, n := range nodes {
		if s, _ := c.lookupSet(n); s != nil {
			out[i] = s.id
		}
	}
	return out
}

// logRefusedEdit records a call of EditConnectionConfigurationSets that the
// Call service refused with sc before the Method ran (§6.7.2: "LogRecords for
// all calls"; §8.4 maps its audit event to a record).
func (c *ConnectionManager) logRefusedEdit(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
	var in fxmethod.ConnectionManagerTypeEditConnectionConfigurationSetsInput
	if methodargs.Unpack(ctx, fxmethod.ConnectionManagerTypeEditConnectionConfigurationSets, args, &in) != ua.StatusOK {
		c.logMethod(ctx, cmEditTag, "", nil, nil, sc)
		return
	}
	c.logRefused(ctx, cmEditTag, uafx.FxEdit(in.Action).String(), in.ConnectionConfigurationSets, sc)
}

// logRefusedProcess is logRefusedEdit of ProcessConnectionConfigurationSets.
func (c *ConnectionManager) logRefusedProcess(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
	var in fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSetsInput
	if methodargs.Unpack(ctx, fxmethod.ConnectionManagerTypeProcessConnectionConfigurationSets, args, &in) != ua.StatusOK {
		c.logMethod(ctx, cmProcessTag, "", nil, nil, sc)
		return
	}
	c.logRefused(ctx, cmProcessTag, uafx.FxProcess(in.Action).String(), in.ConnectionConfigurationSets, sc)
}

// logRefused records a refused call that names sets: one record for each of
// them this ConnectionManager has, so that a client that may not call the
// Method adds no more records than there are sets, and one for the call when
// it names none (library interpretation of the record "for each
// ConnectionConfigurationSet in the invocation", §6.7.4, §6.7.5).
func (c *ConnectionManager) logRefused(ctx context.Context, tag, action string, sets []*ua.NodeID, sc ua.StatusCode) {
	var known []*ua.NodeID
	var results []ua.StatusCode
	for _, n := range c.setNodes(sets) {
		if n != nil {
			known, results = append(known, n), append(results, sc)
		}
	}
	c.logMethod(ctx, tag, action, known, results, sc)
}

// followEvent reports and records the Events of the Manager (§6.7.2): its
// EstablishConnections and CloseConnections calls, the errors they returned
// and the other errors of its runs (§8.10, §8.11), the transitions of the set
// state machines (§6.9.2) and the changes of state of the Connections it
// monitors (§6.8.2).
func (c *ConnectionManager) followEvent(e fxcm.Event) {
	l := c.records
	c.mu.Lock()
	s := c.sets[e.Set.String()]
	c.mu.Unlock()
	set := c.id
	if s != nil {
		set = s.id
		for _, ch := range e.StateChanges {
			if l != nil {
				l.Add(stateRecord(set, ch))
			}
		}
	}
	switch e.Kind {
	case fxcm.EventCall:
		c.auditClientCall(e, set)
		if l != nil {
			c.logCall(l, e, set)
		}
		for _, f := range e.Failures {
			c.closeError(e, set, f)
			c.reported[closeKey{e.Set.String(), e.Run, f.Endpoint}] = true
		}
	case fxcm.EventTransition:
		if l != nil {
			c.logTransition(l, e, s)
		}
		for _, f := range e.Failures {
			// The errors of its CloseConnections calls were reported.
			if k := (closeKey{e.Set.String(), e.Run, f.Endpoint}); f.FxError == uafx.FxErrorCloseConnectionError && c.reported[k] {
				continue
			}
			if l != nil {
				l.Add(c.describe(e, set, f).record)
			}
		}
		maps.DeleteFunc(c.reported, func(k closeKey, _ bool) bool { return k.set == e.Set.String() && k.run == e.Run })
	default:
	}
}

// closeKey is an endpoint whose close failed in a run.
type closeKey struct {
	set string
	run fxcm.RunID
	ep  fxcm.EndpointRef
}

// stateRecord is the record of a change of state of a monitored Connection
// (§6.8.2): "The SourceNode shall be the NodeId of the
// ConnectionConfigurationSet that contains the Connection. The SourceName
// shall be the BrowseName of the Connection with the status change. The
// Message shall include the previous state and the new state of the
// Connection." A change to Error has the Severity of an Error, the others
// that of an Information (library interpretation). It has no EventType: no
// EventType is defined for it.
func stateRecord(set *ua.NodeID, ch fxcm.ConnectionStateChange) ua.LogRecord {
	sev := SeverityInformation
	if ch.To == uafx.ConnectionError {
		sev = SeverityError
	}
	return ua.LogRecord{
		Severity:   sev,
		SourceNode: set,
		SourceName: ch.Connection,
		Message:    ua.NewLocalizedText(fmt.Sprintf("state of %s from %s to %s", ch.Connection, ch.From, ch.To)),
	}
}

// logCall records a call of the Manager, one record per Connection the call
// carried (§6.7.3.2): SourceNode the set, SourceName the BrowseName of the
// Connection, a Message with the action and the outcome, the ErrorCode for
// an error. Library interpretation of "the AdditionalData shall contain any
// related data that was passed in in the Call": the ServerAddress and, for
// EstablishConnections, the CommandMask, not the configuration structures.
// The TraceContext is the span the call passed to the AutomationComponent
// (§6.7.2, OPC 10000-26 §5.6.4).
func (c *ConnectionManager) logCall(l *Log, e fxcm.Event, set *ua.NodeID) {
	sc, outcome := callOutcome(e)
	data := []*ua.NameValuePair{nv("ServerAddress", e.Address)}
	if e.Method == "EstablishConnections" {
		data = append(data, nv("CommandMask", uint32(e.CommandMask)))
	}
	data = append(data, nv("StatusCodeId", sc))
	if sc != ua.StatusGood {
		data = append(data, nv("ErrorCode", sc))
	}
	conns := e.Connections
	if len(conns) == 0 {
		conns = []string{"ConnectionManager"}
	}
	for _, cn := range conns {
		msg := fmt.Sprintf("%s of %s at %s: %s", e.Method, cn, e.Address, outcome)
		if e.Method == "EstablishConnections" {
			msg = fmt.Sprintf("%s (%s) of %s at %s: %s", e.Method, e.CommandMask, cn, e.Address, outcome)
		}
		l.Add(ua.LogRecord{
			Severity:       severityOf(sc),
			EventType:      ua.NewNumericNodeID(0, id.AuditClientUpdateMethodResultEventType),
			SourceNode:     set,
			SourceName:     cn,
			Message:        ua.NewLocalizedText(msg),
			TraceContext:   e.Trace,
			AdditionalData: data,
		})
	}
}

// logTransition records a transition with a HasEffect (§6.9.2):
// SourceNode the set, SourceName the BrowseName of the Transition, a
// Message with its FromState and ToState, and the
// ConnectionConfigurationSetNode, Name and Action of the processing events
// as AdditionalData (§8.6).
func (c *ConnectionManager) logTransition(l *Log, e fxcm.Event, s *cmSet) {
	t := e.Transition.Event()
	if t == 0 || s == nil {
		return
	}
	action := transitionAction(e.Action)
	sev := SeverityInformation
	if e.Transition == fxcm.ProcessingToError {
		sev = SeverityError
	}
	l.Add(ua.LogRecord{
		Severity:   sev,
		EventType:  ua.NewNumericNodeID(c.ns.CM, t),
		SourceNode: s.id,
		SourceName: e.Transition.String(),
		Message: ua.NewLocalizedText(fmt.Sprintf("%s of %s from %s to %s (%s)",
			e.Transition, s.key, e.Transition.From(), e.Transition.To(), action)),
		AdditionalData: []*ua.NameValuePair{
			nv("ConnectionConfigurationSetNode", s.id),
			nv("Name", s.key.Name),
			nv("Action", int32(action)),
		},
	})
}

// logWrite records a write of a SelectionList Variable of a set (§6.8.2):
// SourceNode the Variable, SourceName its BrowseName, and a Message with
// the BrowseName of the set and the old and new values.
func (c *ConnectionManager) logWrite(s *cmSet, x *cmVar, old, nv *ua.DataValue, sc ua.StatusCode) {
	l := c.records
	if l == nil {
		return
	}
	data := []*ua.NameValuePair{
		{Name: "OldValue", Value: valueOf(old)},
		{Name: "NewValue", Value: valueOf(nv)},
		{Name: "StatusCodeId", Value: ua.MustVariant(sc)},
	}
	if sc != ua.StatusGood {
		data = append(data, &ua.NameValuePair{Name: "ErrorCode", Value: ua.MustVariant(sc)})
	}
	l.Add(ua.LogRecord{
		Severity:   severityOf(sc),
		EventType:  ua.NewNumericNodeID(c.ns.CM, fxcmid.AuditUpdateConnectionConfigurationSetEventType),
		SourceNode: x.id,
		SourceName: x.name,
		Message: ua.NewLocalizedText(fmt.Sprintf("%s of %s from %v to %v: %s",
			x.name, s.key.Name, valueOf(old).Value(), valueOf(nv).Value(), sc.Error())),
		AdditionalData: data,
	})
}

// valueOf is the Variant of dv, the null Variant for none.
func valueOf(dv *ua.DataValue) *ua.Variant {
	if dv == nil || dv.Value == nil {
		return &ua.Variant{}
	}
	return dv.Value
}

// transitionAction is the Action of the processing events of a run (§8.6):
// Remove and Reconcile are no FxProcessEnum value, they close what the set
// made, as ActionRemoveConnections does.
func transitionAction(a uafx.FxProcess) uafx.FxProcess {
	if a < 0 {
		return uafx.ActionRemoveConnections
	}
	return a
}
