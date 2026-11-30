// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/otfabric/go-opcua/ua"
)

// DiagnosticInfo in responses (Part 4 §7.12). A client asks for diagnostics
// with the ReturnDiagnostics mask of the RequestHeader (Part 4 §7.32): five
// bits for the service (SymbolicId, LocalizedText, AdditionalInfo,
// InnerStatusCode, InnerDiagnostics) and the same five for the operations.
// Without the mask a response carries no diagnostics at all.
//
// What the server has to say about a status is its description and as
// AdditionalInfo the operation it belongs to, in terms of the request
// (the NodeId, the attribute, the subscription id): never anything that the
// client did not send, such as internal errors, peer addresses or secrets.
// A failed method call has the first failed input argument as its inner
// status, and each failed argument a DiagnosticInfo of its own.
//
// A StatusCode has no SymbolicId: "There are no symbolicIds provided for
// standard StatusCodes", "The symbolicId shall not contain StatusCodes. If the
// localizedText contains a translation for the description of a StatusCode,
// the symbolicId is -1" (§7.12).
//
// A service- or vendor-specific one stays: the fields of an event of HistoryUpdate
// (fieldDiagnostics), and the DiagnosticInfos and the string table that a Handler of
// [Server.RegisterHandler] sets, which are not replaced.

// uaNamespaceURI is the namespace of OPC UA.
const uaNamespaceURI = "http://opcfoundation.org/UA/"

// The bits of one level (service or operation) of ReturnDiagnostics, shifted
// to the bits of the service level.
const (
	diagLocalizedText   = ua.ServiceLevelLocalizedText
	diagAdditionalInfo  = ua.ServiceLevelAdditionalInfo
	diagInnerStatusCode = ua.ServiceLevelInnerStatusCode
	diagInnerDiagnostic = ua.ServiceLevelInnerDiagnostics
	diagLevelBits       = ua.ServiceLevelAll
	diagOperationShift  = 5
)

// diagBuilder builds the DiagnosticInfos of one response and its string
// table.
type diagBuilder struct {
	table []string
	index map[string]int32
}

// newDiagBuilder returns the builder of a response that has the string table
// table.
func newDiagBuilder(table []string) *diagBuilder {
	b := &diagBuilder{table: slices.Clone(table), index: make(map[string]int32, len(table))}
	for i, s := range table {
		if _, ok := b.index[s]; !ok {
			b.index[s] = int32(i)
		}
	}
	return b
}

// str returns the index of s in the string table.
func (b *diagBuilder) str(s string) int32 {
	if i, ok := b.index[s]; ok {
		return i
	}
	i := int32(len(b.table))
	b.table = append(b.table, s)
	b.index[s] = i
	return i
}

// info returns the DiagnosticInfo of status st with the fields bits asks for
// (bits of the service level), or nil if there is nothing to tell.
func (b *diagBuilder) info(bits uint32, st ua.StatusCode, additional string, inner ua.StatusCode) *ua.DiagnosticInfo {
	if st == ua.StatusOK && inner == 0 {
		return nil
	}
	d := &ua.DiagnosticInfo{}
	desc, known := ua.StatusCodes[st&^0xFFFF]
	if bits&diagLocalizedText != 0 && known && desc.Text != "" {
		d.LocalizedText = b.str(desc.Text)
		d.Locale = b.str("en")
		d.EncodingMask |= ua.DiagnosticInfoLocalizedText | ua.DiagnosticInfoLocale
	}
	if bits&diagAdditionalInfo != 0 && additional != "" {
		d.AdditionalInfo = additional
		d.EncodingMask |= ua.DiagnosticInfoAdditionalInfo
	}
	if inner != 0 {
		if bits&diagInnerStatusCode != 0 {
			d.InnerStatusCode = inner
			d.EncodingMask |= ua.DiagnosticInfoInnerStatusCode
		}
		if bits&diagInnerDiagnostic != 0 {
			if in := b.info(bits&^(diagInnerStatusCode|diagInnerDiagnostic|diagAdditionalInfo), inner, "", 0); in != nil {
				d.InnerDiagnosticInfo = in
				d.EncodingMask |= ua.DiagnosticInfoInnerDiagnosticInfo
			}
		}
	}
	if d.EncodingMask == 0 {
		return nil
	}
	return d
}

// maxSymbolicID and maxLocalizedText are the maximum lengths of a symbolicId
// and a localizedText (Part 4 §7.12).
const (
	maxSymbolicID    = 32
	maxLocalizedText = 256
)

// fields returns the DiagnosticInfo of an event of UpdateEventDetails whose
// fields, SelectClauses with the given names, are ignored or invalid: "The
// symbolicId contains the index of each ignored field separated with a space
// and the localizedText contains the symbolic names of the ignored fields"
// (Part 11 §6.9.4.2). It names as many as fit. Nil for nothing to tell.
func (b *diagBuilder) fields(bits uint32, clauses []int, names []string) *ua.DiagnosticInfo {
	d := &ua.DiagnosticInfo{}
	var ids, texts string
	for _, c := range clauses {
		ids = appendWord(ids, strconv.Itoa(c), maxSymbolicID)
		name := names[c]
		if name == historicalConditionIDKey {
			name = "ConditionId"
		}
		texts = appendWord(texts, name, maxLocalizedText)
	}
	if bits&ua.ServiceLevelSymbolicID != 0 && ids != "" {
		d.SymbolicID = b.str(ids)
		d.EncodingMask |= ua.DiagnosticInfoSymbolicID
	}
	if bits&diagLocalizedText != 0 && texts != "" {
		d.LocalizedText = b.str(texts)
		d.EncodingMask |= ua.DiagnosticInfoLocalizedText
	}
	if d.EncodingMask == 0 {
		return nil
	}
	return d
}

// appendWord returns the list s of words separated with a space with one word
// more, and s where that is longer than limit.
func appendWord(s, word string, limit int) string {
	if s != "" {
		word = s + " " + word
	}
	if len(word) > limit {
		return s
	}
	return word
}

// fieldDiagnostics returns the HistoryUpdateResult res, of a history provider,
// with the DiagnosticInfos of the events that name fields, as the ReturnDiagnostics mask of the request asks. Of those
// that the history provider gave, which has no string table, the AdditionalInfo
// and the InnerStatusCode stay where they are asked for.
func fieldDiagnostics(b *diagBuilder, mask uint32, res *ua.HistoryUpdateResult, a historyUpdateAudit) *ua.HistoryUpdateResult {
	if res == nil {
		return nil
	}
	bits := (mask >> diagOperationShift) & diagLevelBits
	var given []*ua.DiagnosticInfo
	for i, d := range res.DiagnosticInfos {
		if d == nil || bits == 0 {
			continue
		}
		g := &ua.DiagnosticInfo{}
		if bits&diagAdditionalInfo != 0 && d.Has(ua.DiagnosticInfoAdditionalInfo) {
			g.AdditionalInfo = d.AdditionalInfo
			g.EncodingMask |= ua.DiagnosticInfoAdditionalInfo
		}
		if bits&diagInnerStatusCode != 0 && d.Has(ua.DiagnosticInfoInnerStatusCode) {
			g.InnerStatusCode = d.InnerStatusCode
			g.EncodingMask |= ua.DiagnosticInfoInnerStatusCode
		}
		if g.EncodingMask != 0 && i < len(res.OperationResults) {
			if given == nil {
				given = emptyDiagnostics(len(res.OperationResults))
			}
			given[i] = g
		}
	}
	res = &ua.HistoryUpdateResult{StatusCode: res.StatusCode, OperationResults: res.OperationResults, DiagnosticInfos: given}
	for i, clauses := range a.fields {
		d := b.fields(bits, clauses, a.fieldNames)
		if d == nil {
			continue
		}
		if res.DiagnosticInfos == nil {
			res.DiagnosticInfos = emptyDiagnostics(len(a.fields))
		}
		res.DiagnosticInfos[i] = d
	}
	return res
}

// emptyDiagnostics returns the DiagnosticInfos of n operations without
// diagnostics.
func emptyDiagnostics(n int) []*ua.DiagnosticInfo {
	out := make([]*ua.DiagnosticInfo, n)
	for i := range out {
		out[i] = &ua.DiagnosticInfo{}
	}
	return out
}

// opDiag describes the outcome of one operation.
type opDiag struct {
	status ua.StatusCode
	info   string
	inner  ua.StatusCode
}

// ops returns the DiagnosticInfos of n operations: empty if none of them
// has diagnostics, otherwise one per operation (Part 4 §7.12). Those of given
// with something to tell stay.
func (b *diagBuilder) ops(given []*ua.DiagnosticInfo, bits uint32, n int, op func(i int) opDiag) []*ua.DiagnosticInfo {
	var out []*ua.DiagnosticInfo
	for i := 0; i < n; i++ {
		o := op(i)
		d, _ := at(given, i)
		if (d == nil || d.EncodingMask == 0) && (o.status&0xC0000000 != 0 || o.inner != 0) {
			d = b.info(bits, o.status, o.info, o.inner)
		}
		if d == nil || d.EncodingMask == 0 {
			continue
		}
		if out == nil {
			out = emptyDiagnostics(n)
		}
		out[i] = d
	}
	if out == nil {
		return []*ua.DiagnosticInfo{}
	}
	return out
}

// addDiagnostics fills the DiagnosticInfos of a response as the
// ReturnDiagnostics mask of the request asks.
func addDiagnostics(req ua.Request, resp ua.Response) {
	if req == nil || resp == nil {
		return
	}
	hdr := req.Header()
	if hdr == nil || hdr.ReturnDiagnostics&ua.ReturnDiagnosticsAll == 0 {
		return
	}
	rh := resp.Header()
	if rh == nil {
		return
	}
	b := newDiagBuilder(rh.StringTable)
	svc := hdr.ReturnDiagnostics & diagLevelBits
	op := (hdr.ReturnDiagnostics >> diagOperationShift) & diagLevelBits
	if svc != 0 && rh.ServiceResult != ua.StatusOK && (rh.ServiceDiagnostics == nil || rh.ServiceDiagnostics.EncodingMask == 0) {
		if d := b.info(svc, rh.ServiceResult, serviceInfo(req, rh.ServiceResult), 0); d != nil {
			rh.ServiceDiagnostics = d
		}
	}
	if op != 0 && rh.ServiceResult&0x80000000 == 0 {
		operationDiagnostics(b, op, req, resp)
	}
	if len(b.table) > 0 {
		rh.StringTable = b.table
	}
}

// serviceInfo is the AdditionalInfo of a failed service.
func serviceInfo(req ua.Request, st ua.StatusCode) string {
	switch st &^ 0xFFFF {
	case ua.StatusBadSessionIDInvalid:
		return "no session for the authentication token of the request (closed, timed out or unknown)"
	case ua.StatusBadSessionNotActivated:
		return "the session has not been activated"
	case ua.StatusBadServiceUnsupported:
		return "the server does not implement " + serviceName(req)
	case ua.StatusBadTooManyOperations:
		return fmt.Sprintf("%s with %d operations exceeds the operation limit of the server", serviceName(req), operationCount(req))
	case ua.StatusBadNothingToDo:
		return serviceName(req) + " without operations"
	default:
		return ""
	}
}

// operationCount returns the number of operations of a request.
func operationCount(req ua.Request) int {
	switch r := req.(type) {
	case *ua.ReadRequest:
		return len(r.NodesToRead)
	case *ua.WriteRequest:
		return len(r.NodesToWrite)
	case *ua.BrowseRequest:
		return len(r.NodesToBrowse)
	case *ua.CallRequest:
		return len(r.MethodsToCall)
	case *ua.HistoryReadRequest:
		return len(r.NodesToRead)
	case *ua.TranslateBrowsePathsToNodeIDsRequest:
		return len(r.BrowsePaths)
	case *ua.CreateMonitoredItemsRequest:
		return len(r.ItemsToCreate)
	case *ua.RegisterNodesRequest:
		return len(r.NodesToRegister)
	case *ua.AddNodesRequest:
		return len(r.NodesToAdd)
	case *ua.DeleteNodesRequest:
		return len(r.NodesToDelete)
	}
	return 0
}

func nodeInfo(n *ua.NodeID) string {
	if n == nil {
		return "null NodeId"
	}
	return n.String()
}

func attrInfo(n *ua.NodeID, a ua.AttributeID) string {
	return fmt.Sprintf("%s, attribute %s", nodeInfo(n), strings.TrimPrefix(a.String(), "AttributeID"))
}

// at returns xs[i] or the zero value.
func at[T any](xs []T, i int) (T, bool) {
	var zero T
	if i < 0 || i >= len(xs) {
		return zero, false
	}
	return xs[i], true
}

// operationDiagnostics fills the operation DiagnosticInfos of a response.
func operationDiagnostics(b *diagBuilder, bits uint32, req ua.Request, resp ua.Response) {
	switch r := resp.(type) {
	case *ua.ReadResponse:
		q, _ := req.(*ua.ReadRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: dataValueStatus(r.Results[i])}
			if q != nil {
				if n, ok := at(q.NodesToRead, i); ok && n != nil {
					o.info = attrInfo(n.NodeID, n.AttributeID)
				}
			}
			return o
		})
	case *ua.WriteResponse:
		q, _ := req.(*ua.WriteRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if q != nil {
				if n, ok := at(q.NodesToWrite, i); ok && n != nil {
					o.info = attrInfo(n.NodeID, n.AttributeID)
				}
			}
			return o
		})
	case *ua.HistoryReadResponse:
		q, _ := req.(*ua.HistoryReadRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if q != nil {
				if n, ok := at(q.NodesToRead, i); ok && n != nil {
					o.info = nodeInfo(n.NodeID)
				}
			}
			return o
		})
	case *ua.HistoryUpdateResponse:
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			res := r.Results[i]
			if res == nil {
				return opDiag{}
			}
			// The fields that an event names (fieldDiagnostics) stay.
			res.DiagnosticInfos = b.ops(res.DiagnosticInfos, bits, len(res.OperationResults), func(j int) opDiag {
				return opDiag{status: res.OperationResults[j]}
			})
			return opDiag{status: res.StatusCode}
		})
	case *ua.CallResponse:
		q, _ := req.(*ua.CallRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			res := r.Results[i]
			if res == nil {
				return opDiag{}
			}
			o := opDiag{status: res.StatusCode}
			for _, a := range res.InputArgumentResults {
				if a&0x80000000 != 0 {
					o.inner = a
					break
				}
			}
			if q != nil {
				if m, ok := at(q.MethodsToCall, i); ok && m != nil {
					o.info = fmt.Sprintf("method %s of object %s", nodeInfo(m.MethodID), nodeInfo(m.ObjectID))
				}
			}
			args := res.InputArgumentResults
			res.InputArgumentDiagnosticInfos = b.ops(res.InputArgumentDiagnosticInfos, bits, len(args), func(j int) opDiag {
				return opDiag{status: args[j], info: fmt.Sprintf("input argument %d", j)}
			})
			return o
		})
	case *ua.BrowseResponse:
		q, _ := req.(*ua.BrowseRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if q != nil {
				if n, ok := at(q.NodesToBrowse, i); ok && n != nil {
					o.info = nodeInfo(n.NodeID)
				}
			}
			return o
		})
	case *ua.BrowseNextResponse:
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			if res := r.Results[i]; res != nil {
				return opDiag{status: res.StatusCode, info: fmt.Sprintf("continuation point %d", i)}
			}
			return opDiag{}
		})
	case *ua.TranslateBrowsePathsToNodeIDsResponse:
		q, _ := req.(*ua.TranslateBrowsePathsToNodeIDsRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if q != nil {
				if p, ok := at(q.BrowsePaths, i); ok && p != nil {
					o.info = "browse path from " + nodeInfo(p.StartingNode)
				}
			}
			return o
		})
	case *ua.AddNodesResponse:
		q, _ := req.(*ua.AddNodesRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if q != nil {
				if n, ok := at(q.NodesToAdd, i); ok && n != nil && n.BrowseName != nil {
					o.info = "node " + n.BrowseName.Name
				}
			}
			return o
		})
	case *ua.AddReferencesResponse:
		q, _ := req.(*ua.AddReferencesRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if q != nil {
				if n, ok := at(q.ReferencesToAdd, i); ok && n != nil {
					o.info = "reference from " + nodeInfo(n.SourceNodeID)
				}
			}
			return o
		})
	case *ua.DeleteNodesResponse:
		q, _ := req.(*ua.DeleteNodesRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if q != nil {
				if n, ok := at(q.NodesToDelete, i); ok && n != nil {
					o.info = nodeInfo(n.NodeID)
				}
			}
			return o
		})
	case *ua.DeleteReferencesResponse:
		q, _ := req.(*ua.DeleteReferencesRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if q != nil {
				if n, ok := at(q.ReferencesToDelete, i); ok && n != nil {
					o.info = "reference from " + nodeInfo(n.SourceNodeID)
				}
			}
			return o
		})
	case *ua.CreateMonitoredItemsResponse:
		q, _ := req.(*ua.CreateMonitoredItemsRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if q != nil {
				if n, ok := at(q.ItemsToCreate, i); ok && n != nil && n.ItemToMonitor != nil {
					o.info = attrInfo(n.ItemToMonitor.NodeID, n.ItemToMonitor.AttributeID)
				}
			}
			return o
		})
	case *ua.ModifyMonitoredItemsResponse:
		q, _ := req.(*ua.ModifyMonitoredItemsRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if q != nil {
				if n, ok := at(q.ItemsToModify, i); ok && n != nil {
					o.info = fmt.Sprintf("monitored item %d", n.MonitoredItemID)
				}
			}
			return o
		})
	case *ua.SetMonitoringModeResponse:
		q, _ := req.(*ua.SetMonitoringModeRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if q != nil {
				if n, ok := at(q.MonitoredItemIDs, i); ok {
					o.info = fmt.Sprintf("monitored item %d", n)
				}
			}
			return o
		})
	case *ua.DeleteMonitoredItemsResponse:
		q, _ := req.(*ua.DeleteMonitoredItemsRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if q != nil {
				if n, ok := at(q.MonitoredItemIDs, i); ok {
					o.info = fmt.Sprintf("monitored item %d", n)
				}
			}
			return o
		})
	case *ua.SetTriggeringResponse:
		q, _ := req.(*ua.SetTriggeringRequest)
		link := func(ids []uint32, i int) string {
			if n, ok := at(ids, i); ok {
				return fmt.Sprintf("link to monitored item %d", n)
			}
			return ""
		}
		var add, remove []uint32
		if q != nil {
			add, remove = q.LinksToAdd, q.LinksToRemove
		}
		r.AddDiagnosticInfos = b.ops(r.AddDiagnosticInfos, bits, len(r.AddResults), func(i int) opDiag {
			return opDiag{status: r.AddResults[i], info: link(add, i)}
		})
		r.RemoveDiagnosticInfos = b.ops(r.RemoveDiagnosticInfos, bits, len(r.RemoveResults), func(i int) opDiag {
			return opDiag{status: r.RemoveResults[i], info: link(remove, i)}
		})
	case *ua.SetPublishingModeResponse:
		q, _ := req.(*ua.SetPublishingModeRequest)
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			return opDiag{status: r.Results[i], info: subscriptionInfo(q, i)}
		})
	case *ua.DeleteSubscriptionsResponse:
		q, _ := req.(*ua.DeleteSubscriptionsRequest)
		var ids []uint32
		if q != nil {
			ids = q.SubscriptionIDs
		}
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{status: r.Results[i]}
			if n, ok := at(ids, i); ok {
				o.info = fmt.Sprintf("subscription %d", n)
			}
			return o
		})
	case *ua.TransferSubscriptionsResponse:
		q, _ := req.(*ua.TransferSubscriptionsRequest)
		var ids []uint32
		if q != nil {
			ids = q.SubscriptionIDs
		}
		r.DiagnosticInfos = b.ops(r.DiagnosticInfos, bits, len(r.Results), func(i int) opDiag {
			o := opDiag{}
			if res := r.Results[i]; res != nil {
				o.status = res.StatusCode
			}
			if n, ok := at(ids, i); ok {
				o.info = fmt.Sprintf("subscription %d", n)
			}
			return o
		})
	}
}

func subscriptionInfo(q *ua.SetPublishingModeRequest, i int) string {
	if q == nil {
		return ""
	}
	if n, ok := at(q.SubscriptionIDs, i); ok {
		return fmt.Sprintf("subscription %d", n)
	}
	return ""
}

// dataValueStatus returns the status of a DataValue result.
func dataValueStatus(dv *ua.DataValue) ua.StatusCode {
	if dv == nil {
		return ua.StatusOK
	}
	return dv.Status
}
