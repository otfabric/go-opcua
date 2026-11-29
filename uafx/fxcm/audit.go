// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// auditEntry is the prefix of the AuditEntryIds of the run (§6.7.3.2).
func (x *run) auditEntry() string { return fmt.Sprintf("fxcm:%s:run:%d", x.r.key, x.r.id) }

// audited returns ctx with the AuditEntryId of a call of the run on t and
// the EventCall of the call. The AuditEntryId is unique per call: "a string
// parameter that is used to carry an audit record id" allows the Client "to
// pass the identifier for this entry with the request" (OPC 10000-4 §6.5.2),
// so that the audit event of the ConnectionManager and that of the
// AutomationComponent are found from each other.
func (x *run) audited(ctx context.Context, t *target, method string, object, methodID *ua.NodeID, in []*ua.Variant) (context.Context, Event) {
	ev := Event{Kind: EventCall, Set: x.r.key, Run: x.r.id, Method: method, Address: t.addr.Address,
		Time:         time.Now(),
		AuditEntryID: fmt.Sprintf("%s:call:%d", x.auditEntry(), x.calls.Add(1)),
		ServerURI:    t.uri(), Namespaces: slices.Clone(t.nsa),
		ObjectID: t.expanded(object), MethodID: t.expanded(methodID),
		InputArguments: in,
	}
	return opcua.WithAuditEntryID(ctx, ev.AuditEntryID), ev
}

// uri is the ApplicationUri of the server of t, as far as it is known: that
// of an IdentifiedSession, the one identify read (with a Store), or the
// ServerUri of the ServerAddress (§9.2).
func (t *target) uri() string {
	if is, ok := t.sess.(IdentifiedSession); ok {
		if u := is.ServerIdentity().ApplicationURI; u != "" {
			return u
		}
	}
	if u := t.evidenceNow().ApplicationURI; u != "" {
		return u
	}
	return t.addr.ServerURI
}

// expanded is n as an ExpandedNodeId with the namespaceUri and serverIndex 0
// (OPC 10000-5 §6.4.37: "The ExpandedNodeId shall use a namespaceUri, the
// serverIndex shall be set to 0"), null for nil.
func (t *target) expanded(n *ua.NodeID) *ua.ExpandedNodeID {
	if n == nil {
		return ua.NewTwoByteExpandedNodeID(0)
	}
	if i := int(n.Namespace()); i < len(t.nsa) {
		return ua.NewExpandedNodeID(n, t.nsa[i], 0)
	}
	return ua.NewExpandedNodeID(n, "", 0)
}

// closeFailures are the errors CloseConnections returned for the records
// send of recs (Part 81 §8.11): f for all of them when results is nil,
// otherwise the Bad results, without Bad_NodeIdUnknown: an endpoint that does
// not exist is closed (closeRecords).
func closeFailures(recs []*record, send []int, results []ua.StatusCode, f Failure) []RunFailure {
	var out []RunFailure
	for j, i := range send {
		if results != nil {
			if !bad(results[j]) || results[j] == ua.StatusBadNodeIDUnknown {
				continue
			}
			f = Failure{FxError: uafx.FxErrorCloseConnectionError, Status: results[j]}
		}
		out = append(out, RunFailure{Endpoint: recs[i].Endpoint, Node: recs[i].NodeID, Failure: f})
	}
	return out
}
