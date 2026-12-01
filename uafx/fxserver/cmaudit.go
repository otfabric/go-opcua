// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"fmt"
	"slices"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxdataid"
)

// sourceCall is the SourceName of AuditUpdateMethodEventType, "The SourceName
// for Events of this type shall be "Attribute/Call"" (OPC 10000-5 §6.4.27),
// and sourceClientCall that of AuditClientUpdateMethodResultEventType
// ("Client/Call", §6.4.37).
const (
	sourceCall       = "Attribute/Call"
	sourceClientCall = "Client/Call"
)

// auditClientCall reports the AuditClientUpdateMethodResultEventType event
// (OPC 10000-5 §6.4.37) of a call of the Manager: "If Auditing is supported,
// the ConnectionManager shall generate an Event of
// AuditClientUpdateMethodResultEventType for all calls of the
// EstablishConnections Method and shall pass the AuditEntryId as part of the
// Method invocation" (Part 81 §6.7.3.2). A CloseConnections call, which
// changes the state of the system too (OPC 10000-4 §6.5.9), has one as well.
// SourceNode is the ConnectionConfigurationSet ("the NodeId of the Object
// that is related to the action", OPC 10000-5 §6.4.36), ClientAuditEntryId
// the AuditEntryId of the call and ActionTimeStamp when it was sent.
// ClientUserId is null: the Manager does not know the identity its Dialer
// uses.
//
// The arguments are all in the event. EstablishConnections passes the
// CommandMask, the AssetVerifications, the ConnectionEndpointConfigurations,
// the ReserveCommunicationIds and the CommunicationConfigurations (§6.2.4.2),
// CloseConnections the NodeIds of the endpoints and Remove (§6.2.5.1): the keys of a
// SecurityGroup are in no argument (the AutomationComponent pulls them from
// the SKS). OPC 10000-5 §6.4.37 has no exception for an argument; the credentials in
// the properties of a PubSubConfiguration, such as the password of a broker, are null
// in it nevertheless (Event.InputArguments): whoever may read audit events need not
// have them.
func (c *ConnectionManager) auditClientCall(e fxcm.Event, set *ua.NodeID) {
	if !c.srv.Auditing() {
		return
	}
	sc, outcome := callOutcome(e)
	in, out := c.callArguments(e)
	c.srv.ReportAuditEvent(context.Background(), &server.BaseEvent{
		EventType:  ua.NewNumericNodeID(0, id.AuditClientUpdateMethodResultEventType),
		SourceNode: set,
		SourceName: sourceClientCall,
		Message:    ua.NewLocalizedText(fmt.Sprintf("%s at %s: %s", e.Method, e.Address, outcome)),
		Fields: map[string]*ua.Variant{
			"ActionTimeStamp":    ua.MustVariant(e.Time),
			"Status":             ua.MustVariant(sc.Uint32()&0x80000000 == 0),
			"ClientAuditEntryId": ua.MustVariant(e.AuditEntryID),
			"ServerUri":          ua.MustVariant(e.ServerURI),
			"ObjectId":           ua.MustVariant(e.ObjectID),
			"MethodId":           ua.MustVariant(e.MethodID),
			"StatusCodeId":       ua.MustVariant(sc),
			"InputArguments":     ua.MustVariant(in),
			"OutputArguments":    ua.MustVariant(out),
		},
	}, c.id)
}

// callOutcome is the StatusCode of a call of the Manager, and its text.
func callOutcome(e fxcm.Event) (ua.StatusCode, string) {
	if e.Err != nil {
		return fxcm.StatusOf(e.Err), e.Err.Error()
	}
	return e.Status, e.Status.Error()
}

// callArguments are the arguments of a call of the Manager as this server
// shows them. The structures of EstablishConnections are of the UAFX Data
// namespace, whose index on the other server may be another than here: a
// client of this server decodes them by the NamespaceArray of this server
// (OPC 10000-6 §5.2.2.15), so their TypeIds are those of this server. The
// NodeIds in the arguments are of the server of ServerUri, as they were
// sent. Structures that cannot be decoded (a response that is no answer to
// the call) leave the arguments out: an empty array.
func (c *ConnectionManager) callArguments(e fxcm.Event) (in, out []*ua.Variant) {
	in, out = e.InputArguments, e.OutputArguments
	if e.Method == "EstablishConnections" {
		data := slices.Index(e.Namespaces, fxdataid.NamespaceURI)
		in = recode(in, data, c.ns.Data, uafx.DecodeEstablishConnectionsRequest, uafx.EncodeEstablishConnectionsRequest)
		out = recode(out, data, c.ns.Data, uafx.DecodeEstablishConnectionsResult, uafx.EncodeEstablishConnectionsResult)
	}
	return variants(in), variants(out)
}

// recode returns the arguments vs, whose structures are of the namespace
// from, with those of the namespace to; none when they cannot be decoded.
func recode[T any](vs []*ua.Variant, from int, to uint16, decode func([]*ua.Variant, uint16) (T, error), encode func(T, uint16) ([]*ua.Variant, error)) []*ua.Variant {
	if len(vs) == 0 || from < 0 {
		return nil
	}
	v, err := decode(vs, uint16(from))
	if err != nil {
		return nil
	}
	out, _ := encode(v, to)
	return out
}

// closeError reports an error CloseConnections returned, as a
// CloseConnectionErrorEventType event ("generated by a ConnectionManager when
// an error is returned on a CloseConnection Method invocation", Part 81
// §8.11) and, with the log, as a record. It is reported at the call, which
// has the errors of every endpoint; the failures of the run have the first
// of each endpoint (§10.19) and are recorded at its end (logFailure).
func (c *ConnectionManager) closeError(e fxcm.Event, set *ua.NodeID, f fxcm.RunFailure) {
	d := c.describe(e, set, f)
	// "GroupingId shall contain the string representation of the NodeId
	// associated with the close activity" (§8.11): library interpretation,
	// the NodeId of the ConnectionEndpoint that was closed, on the server
	// of the call. Neither the EventType nor BaseLogEventType declares it.
	group := ua.MustVariant(f.Node.String())
	fields := map[string]*ua.Variant{
		"ErrorCode":     ua.MustVariant(f.Status),
		"ErrorCodeNode": ua.MustVariant(d.node),
		"GroupingId":    group,
	}
	if e.Trace != nil {
		fields["TraceContext"] = ua.MustVariant(ua.NewExtensionObject(e.Trace))
	}
	c.srv.ReportEvent(&server.BaseEvent{
		EventType:  ua.NewNumericNodeID(c.ns.CM, d.typ),
		SourceNode: set,
		SourceName: d.name,
		Message:    ua.NewLocalizedText(d.msg),
		Severity:   SeverityError,
		Fields:     logEntryClass(fields),
	}, c.id)
	if c.records != nil {
		d.record.TraceContext = e.Trace
		d.record.AdditionalData = append(d.record.AdditionalData, &ua.NameValuePair{Name: "GroupingId", Value: group})
		c.records.Add(d.record)
	}
}

// failureText is what the events and records of a failure have (§8.10,
// §8.11).
type failureText struct {
	typ    uint32
	name   string
	node   *ua.NodeID
	msg    string
	record ua.LogRecord
}

// describe describes a failure of a run (§8.10, §8.11): SourceNode the set,
// SourceName the BrowseName of the Connection or "ConnectionManager", a
// Message with the FxErrorEnum value, and the ErrorCode and ErrorCodeNode as
// AdditionalData. The EventType is CloseConnectionErrorEventType for a
// CloseConnectionError, EstablishConnectionErrorEventType otherwise. Library
// interpretation: ErrorCodeNode is the Connection, which §8.11 requires for a
// close; the Manager does not report the node inside the Connection that
// failed, so for an establish it is the Connection too (§8.10: "It may be
// null if no specific Node is related").
func (c *ConnectionManager) describe(e fxcm.Event, set *ua.NodeID, f fxcm.RunFailure) failureText {
	d := failureText{typ: fxcmid.EstablishConnectionErrorEventType, name: "ConnectionManager", node: ua.NewTwoByteNodeID(0)}
	what := "processing"
	if f.FxError == uafx.FxErrorCloseConnectionError {
		d.typ, what = fxcmid.CloseConnectionErrorEventType, "closing"
	}
	// The action taken: the call, or the Action of the run.
	action := e.Method
	if e.Kind != fxcm.EventCall {
		action = transitionAction(e.Action).String()
	}
	if f.Endpoint.Connection != "" {
		d.name = f.Endpoint.Connection
		if set.Type() == ua.NodeIDTypeString {
			cn := ua.NewStringNodeID(c.ns.CM, fmt.Sprintf("%s.Conn[%s]", set.StringID(), idPart(d.name)))
			if c.srv.Node(cn) != nil {
				d.node = cn
			}
		}
	}
	of := d.name
	if f.Endpoint.Endpoint > 0 {
		of = fmt.Sprintf("%s, Endpoint%d,", d.name, f.Endpoint.Endpoint)
	}
	d.msg = fmt.Sprintf("%s %s of %s failed: %s (%s)", what, action, of, f.FxError, f.Status.Error())
	d.record = ua.LogRecord{
		Severity:   SeverityError,
		EventType:  ua.NewNumericNodeID(c.ns.CM, d.typ),
		SourceNode: set,
		SourceName: d.name,
		Message:    ua.NewLocalizedText(d.msg),
		AdditionalData: []*ua.NameValuePair{
			nv("ErrorCode", f.Status),
			nv("ErrorCodeNode", d.node),
			nv("FxError", int32(f.FxError)),
		},
	}
	return d
}
