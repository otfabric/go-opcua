// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// limitServer is a scripted server with OperationLimits, each with a value of
// its own so that a client that takes another one is found out. It records
// the number of operations of each request and answers each operation with a
// result that names it.
type limitServer struct {
	mu sync.Mutex
	// sizes are the operations of the requests of each service.
	sizes map[string][]int
	// failAt and shortAt are the requests of a service, from 1, that are
	// answered with a ServiceFault or with one result too few.
	failAt, shortAt map[string]int
	// refusal is the ServiceResult of the fault, Bad_InternalError when zero.
	refusal ua.StatusCode
	// log are the operations that were carried out, by service.
	log map[string][]string
	seq int
}

// take returns the sizes of the requests of service since the last take.
func (l *limitServer) take(service string) []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.sizes[service]
	delete(l.sizes, service)
	return s
}

// operations returns the operations of service since the last call.
func (l *limitServer) operations(service string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.log[service]
	delete(l.log, service)
	return s
}

// fail makes the request number at of service fail, short makes it one
// result too few.
func (l *limitServer) fail(service string, at int, short bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sizes, l.log = map[string][]int{}, map[string][]string{}
	l.failAt, l.shortAt = map[string]int{}, map[string]int{}
	if short {
		l.shortAt[service] = at
	} else {
		l.failAt[service] = at
	}
}

// request records a request of service with n operations, described by op,
// and returns the number of results to answer with.
func (l *limitServer) request(service string, n int, op func(i int) string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sizes[service] = append(l.sizes[service], n)
	switch at := len(l.sizes[service]); at {
	case l.failAt[service]:
		if l.refusal != 0 {
			return 0, l.refusal
		}
		return 0, ua.StatusBadInternalError
	case l.shortAt[service]:
		n--
	}
	for i := range n {
		l.log[service] = append(l.log[service], op(i))
	}
	return n, nil
}

// next numbers the results of the server, as a StatusCode.
func (l *limitServer) next() ua.StatusCode {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	return ua.StatusCode(l.seq)
}

// statuses are n numbered StatusCodes.
func (l *limitServer) statuses(n int) []ua.StatusCode {
	out := make([]ua.StatusCode, n)
	for i := range out {
		out[i] = l.next()
	}
	return out
}

var scriptedLimits = map[uint32]uint32{
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead:                          20,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerWrite:                         20,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerBrowse:                        2,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryReadData:               3,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryReadEvents:             4,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryUpdateData:             5,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryUpdateEvents:           6,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRegisterNodes:                 7,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerTranslateBrowsePathsToNodeIDs: 8,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerNodeManagement:                9,
	id.ServerServerCapabilitiesOperationLimitsMaxMonitoredItemsPerCall:                 10,
}

func handle[T ua.Request](h func(T) (ua.Response, error)) server.Handler {
	return func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		return h(r.(T))
	}
}

func newLimitServer(t *testing.T) (*limitServer, string) {
	l := &limitServer{sizes: map[string][]int{}, log: map[string][]string{}}
	node := func(ids []*ua.NodeID) func(int) string { return func(i int) string { return ids[i].StringID() } }
	num := func(ids []uint32) func(int) string { return func(i int) string { return fmt.Sprint(ids[i]) } }
	handlers := map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: handle(func(r *ua.ReadRequest) (ua.Response, error) {
			res := &ua.ReadResponse{ResponseHeader: okHeader(r)}
			for _, rv := range r.NodesToRead {
				v := valueDV(int32(0))
				if limit, ok := scriptedLimits[rv.NodeID.IntID()]; ok && rv.NodeID.Namespace() == 0 {
					v = valueDV(limit)
				}
				res.Results = append(res.Results, v)
			}
			return res, nil
		}),
		id.BrowseRequestEncodingDefaultBinary: handle(func(r *ua.BrowseRequest) (ua.Response, error) {
			n, err := l.request("Browse", len(r.NodesToBrowse), func(i int) string { return r.NodesToBrowse[i].NodeID.StringID() })
			res := &ua.BrowseResponse{ResponseHeader: okHeader(r)}
			for i := range n {
				res.Results = append(res.Results, &ua.BrowseResult{ContinuationPoint: []byte("cp-" + r.NodesToBrowse[i].NodeID.StringID())})
			}
			return res, err
		}),
		id.BrowseNextRequestEncodingDefaultBinary: handle(func(r *ua.BrowseNextRequest) (ua.Response, error) {
			service := "BrowseNext"
			if r.ReleaseContinuationPoints {
				service = "BrowseRelease"
			}
			n, err := l.request(service, len(r.ContinuationPoints), func(i int) string { return string(r.ContinuationPoints[i]) })
			res := &ua.BrowseNextResponse{ResponseHeader: okHeader(r)}
			if r.ReleaseContinuationPoints {
				n = 0 // "the results ... arrays are empty" (Part 4 §5.9.3.2)
			}
			for i := range n {
				br := &ua.BrowseResult{}
				if i == 0 {
					br.ContinuationPoint = append([]byte("next-"), r.ContinuationPoints[i]...)
				}
				res.Results = append(res.Results, br)
			}
			return res, err
		}),
		id.RegisterNodesRequestEncodingDefaultBinary: handle(func(r *ua.RegisterNodesRequest) (ua.Response, error) {
			n, err := l.request("RegisterNodes", len(r.NodesToRegister), node(r.NodesToRegister))
			res := &ua.RegisterNodesResponse{ResponseHeader: okHeader(r)}
			for i := range n {
				res.RegisteredNodeIDs = append(res.RegisteredNodeIDs, ua.NewStringNodeID(1, "reg-"+r.NodesToRegister[i].StringID()))
			}
			return res, err
		}),
		id.UnregisterNodesRequestEncodingDefaultBinary: handle(func(r *ua.UnregisterNodesRequest) (ua.Response, error) {
			_, err := l.request("UnregisterNodes", len(r.NodesToUnregister), node(r.NodesToUnregister))
			return &ua.UnregisterNodesResponse{ResponseHeader: okHeader(r)}, err
		}),
		id.TranslateBrowsePathsToNodeIDsRequestEncodingDefaultBinary: handle(func(r *ua.TranslateBrowsePathsToNodeIDsRequest) (ua.Response, error) {
			n, err := l.request("Translate", len(r.BrowsePaths), func(i int) string { return r.BrowsePaths[i].StartingNode.StringID() })
			res := &ua.TranslateBrowsePathsToNodeIDsResponse{ResponseHeader: okHeader(r)}
			for range n {
				res.Results = append(res.Results, &ua.BrowsePathResult{StatusCode: l.next()})
			}
			return res, err
		}),
		id.AddNodesRequestEncodingDefaultBinary: handle(func(r *ua.AddNodesRequest) (ua.Response, error) {
			n, err := l.request("AddNodes", len(r.NodesToAdd), func(i int) string { return r.NodesToAdd[i].BrowseName.Name })
			res := &ua.AddNodesResponse{ResponseHeader: okHeader(r)}
			for i := range n {
				res.Results = append(res.Results, &ua.AddNodesResult{AddedNodeID: ua.NewStringNodeID(1, r.NodesToAdd[i].BrowseName.Name)})
			}
			return res, err
		}),
		id.DeleteNodesRequestEncodingDefaultBinary: handle(func(r *ua.DeleteNodesRequest) (ua.Response, error) {
			n, err := l.request("DeleteNodes", len(r.NodesToDelete), func(i int) string { return r.NodesToDelete[i].NodeID.StringID() })
			return &ua.DeleteNodesResponse{ResponseHeader: okHeader(r), Results: l.statuses(n)}, err
		}),
		id.AddReferencesRequestEncodingDefaultBinary: handle(func(r *ua.AddReferencesRequest) (ua.Response, error) {
			n, err := l.request("AddReferences", len(r.ReferencesToAdd), func(i int) string { return r.ReferencesToAdd[i].SourceNodeID.StringID() })
			return &ua.AddReferencesResponse{ResponseHeader: okHeader(r), Results: l.statuses(n)}, err
		}),
		id.DeleteReferencesRequestEncodingDefaultBinary: handle(func(r *ua.DeleteReferencesRequest) (ua.Response, error) {
			n, err := l.request("DeleteReferences", len(r.ReferencesToDelete), func(i int) string { return r.ReferencesToDelete[i].SourceNodeID.StringID() })
			return &ua.DeleteReferencesResponse{ResponseHeader: okHeader(r), Results: l.statuses(n)}, err
		}),
		id.HistoryReadRequestEncodingDefaultBinary: handle(func(r *ua.HistoryReadRequest) (ua.Response, error) {
			service := "HistoryRead"
			if r.ReleaseContinuationPoints {
				service = "HistoryRelease"
			}
			n, err := l.request(service, len(r.NodesToRead), func(i int) string {
				op := r.NodesToRead[i].NodeID.StringID() + string(r.NodesToRead[i].ContinuationPoint)
				if d, ok := r.HistoryReadDetails.Value.(*ua.ReadProcessedDetails); ok {
					op += fmt.Sprintf(" %d of %d", d.AggregateType[i].IntID(), len(d.AggregateType))
				}
				return op
			})
			res := &ua.HistoryReadResponse{ResponseHeader: okHeader(r)}
			for i := range n {
				hr := &ua.HistoryReadResult{HistoryData: ua.NewExtensionObject(nil)}
				if i == 0 && !r.ReleaseContinuationPoints {
					hr.ContinuationPoint = []byte("+cp")
				}
				res.Results = append(res.Results, hr)
			}
			return res, err
		}),
		id.HistoryUpdateRequestEncodingDefaultBinary: handle(func(r *ua.HistoryUpdateRequest) (ua.Response, error) {
			n, err := l.request("HistoryUpdate", len(r.HistoryUpdateDetails), func(i int) string { return fmt.Sprintf("%T", r.HistoryUpdateDetails[i].Value) })
			res := &ua.HistoryUpdateResponse{ResponseHeader: okHeader(r)}
			for range n {
				res.Results = append(res.Results, &ua.HistoryUpdateResult{StatusCode: l.next()})
			}
			return res, err
		}),
		id.CreateMonitoredItemsRequestEncodingDefaultBinary: handle(func(r *ua.CreateMonitoredItemsRequest) (ua.Response, error) {
			n, err := l.request("Monitor", len(r.ItemsToCreate), func(i int) string { return r.ItemsToCreate[i].ItemToMonitor.NodeID.StringID() })
			res := &ua.CreateMonitoredItemsResponse{ResponseHeader: okHeader(r)}
			for i := range n {
				item := &ua.MonitoredItemCreateResult{MonitoredItemID: 100 + r.ItemsToCreate[i].RequestedParameters.ClientHandle, FilterResult: ua.NewExtensionObject(nil)}
				if r.ItemsToCreate[i].ItemToMonitor.NodeID.StringID() == "bad" {
					item.StatusCode, item.MonitoredItemID = ua.StatusBadNodeIDUnknown, 0
				}
				res.Results = append(res.Results, item)
			}
			return res, err
		}),
		id.ModifyMonitoredItemsRequestEncodingDefaultBinary: handle(func(r *ua.ModifyMonitoredItemsRequest) (ua.Response, error) {
			n, err := l.request("Modify", len(r.ItemsToModify), func(i int) string { return fmt.Sprint(r.ItemsToModify[i].MonitoredItemID) })
			res := &ua.ModifyMonitoredItemsResponse{ResponseHeader: okHeader(r)}
			for range n {
				res.Results = append(res.Results, &ua.MonitoredItemModifyResult{FilterResult: ua.NewExtensionObject(nil)})
			}
			return res, err
		}),
		id.SetMonitoringModeRequestEncodingDefaultBinary: handle(func(r *ua.SetMonitoringModeRequest) (ua.Response, error) {
			n, err := l.request("SetMode", len(r.MonitoredItemIDs), num(r.MonitoredItemIDs))
			return &ua.SetMonitoringModeResponse{ResponseHeader: okHeader(r), Results: make([]ua.StatusCode, n)}, err
		}),
		id.DeleteMonitoredItemsRequestEncodingDefaultBinary: handle(func(r *ua.DeleteMonitoredItemsRequest) (ua.Response, error) {
			n, err := l.request("Delete", len(r.MonitoredItemIDs), num(r.MonitoredItemIDs))
			return &ua.DeleteMonitoredItemsResponse{ResponseHeader: okHeader(r), Results: make([]ua.StatusCode, n)}, err
		}),
		id.SetTriggeringRequestEncodingDefaultBinary: handle(func(r *ua.SetTriggeringRequest) (ua.Response, error) {
			links := append(append([]uint32{}, r.LinksToRemove...), r.LinksToAdd...)
			n, err := l.request("Trigger", len(links), func(i int) string {
				if i < len(r.LinksToRemove) {
					return fmt.Sprint("-", links[i])
				}
				return fmt.Sprint("+", links[i])
			})
			rm := min(n, len(r.LinksToRemove))
			if n < len(links) && len(r.LinksToAdd) == 0 {
				rm = n
			}
			return &ua.SetTriggeringResponse{ResponseHeader: okHeader(r), RemoveResults: make([]ua.StatusCode, rm), AddResults: make([]ua.StatusCode, n-rm)}, err
		}),
	}
	_, url := newScriptedServer(t, handlers, server.WithOperationLimits(server.OperationalLimits{}))
	return l, url
}

// names are n strings "n0", "n1", ...
func names(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("n%d", i)
	}
	return out
}

func nodeIDs(n int) []*ua.NodeID {
	out := make([]*ua.NodeID, n)
	for i, s := range names(n) {
		out[i] = ua.NewStringNodeID(1, s)
	}
	return out
}

func repeat[T any](n int, f func(i int) T) []T {
	out := make([]T, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

// TestHonourOperationLimits_Services: every service with more than one
// operation is split by the limit of OperationLimitsType that applies to it
// (OPC 10000-5 §6.3.11), with the operations and the results in order, and a
// request of it that fails, or has a result too few, fails the call after
// the requests before it.
func TestHonourOperationLimits_Services(t *testing.T) {
	t.Parallel()
	l, url := newLimitServer(t)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx := context.Background()
	hist := func(n int) []*ua.HistoryReadValueID {
		return repeat(n, func(i int) *ua.HistoryReadValueID {
			return &ua.HistoryReadValueID{NodeID: ua.NewStringNodeID(1, names(n)[i])}
		})
	}
	ref := func(i int) *ua.AddReferencesItem {
		return &ua.AddReferencesItem{SourceNodeID: ua.NewStringNodeID(1, fmt.Sprintf("n%d", i)), ReferenceTypeID: ua.NewTwoByteNodeID(35), TargetNodeID: ua.NewTwoByteExpandedNodeID(1)}
	}
	statuses := func(codes []ua.StatusCode) []any {
		return repeat(len(codes), func(i int) any { return codes[i] })
	}
	histUpdate := func(res *ua.HistoryUpdateResponse, err error) ([]any, error) {
		if err != nil {
			return nil, err
		}
		return repeat(len(res.Results), func(i int) any { return res.Results[i].StatusCode }), nil
	}
	histRead := func(res *ua.HistoryReadResponse, err error) ([]any, error) {
		if err != nil {
			return nil, err
		}
		return repeat(len(res.Results), func(i int) any { return res.Results[i] }), nil
	}
	cases := []struct {
		name, service string
		n             int
		sizes         []int
		// numbered results are those of l.next: they must be in order.
		numbered bool
		// results says the response has one result per operation.
		results bool
		call    func(n int) ([]any, error)
	}{
		{"RegisterNodes", "RegisterNodes", 15, []int{7, 7, 1}, false, true, func(n int) ([]any, error) {
			res, err := c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: nodeIDs(n)})
			if err != nil {
				return nil, err
			}
			for i, nid := range res.RegisteredNodeIDs {
				require.Equal(t, fmt.Sprintf("reg-n%d", i), nid.StringID())
			}
			return repeat(len(res.RegisteredNodeIDs), func(i int) any { return res.RegisteredNodeIDs[i] }), nil
		}},
		{"UnregisterNodes", "UnregisterNodes", 15, []int{7, 7, 1}, false, false, func(n int) ([]any, error) {
			res, err := c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: nodeIDs(n)})
			if err == nil {
				require.NotNil(t, res.ResponseHeader)
			}
			return nil, err
		}},
		{"TranslateBrowsePaths", "Translate", 17, []int{8, 8, 1}, true, true, func(n int) ([]any, error) {
			res, err := c.TranslateBrowsePathsToNodeIDs(ctx, &ua.TranslateBrowsePathsToNodeIDsRequest{BrowsePaths: repeat(n, func(i int) *ua.BrowsePath {
				return &ua.BrowsePath{StartingNode: nodeIDs(n)[i], RelativePath: &ua.RelativePath{}}
			})})
			if err != nil {
				return nil, err
			}
			return repeat(len(res.Results), func(i int) any { return res.Results[i].StatusCode }), nil
		}},
		{"AddNodes", "AddNodes", 19, []int{9, 9, 1}, false, true, func(n int) ([]any, error) {
			res, err := c.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: repeat(n, func(i int) *ua.AddNodesItem {
				return &ua.AddNodesItem{
					ParentNodeID: ua.NewTwoByteExpandedNodeID(85), ReferenceTypeID: ua.NewTwoByteNodeID(35), RequestedNewNodeID: ua.NewTwoByteExpandedNodeID(0),
					BrowseName: &ua.QualifiedName{Name: names(n)[i]}, NodeClass: ua.NodeClassObject, NodeAttributes: ua.NewExtensionObject(nil), TypeDefinition: ua.NewTwoByteExpandedNodeID(58),
				}
			})})
			if err != nil {
				return nil, err
			}
			for i, r := range res.Results {
				require.Equal(t, fmt.Sprintf("n%d", i), r.AddedNodeID.StringID())
			}
			return repeat(len(res.Results), func(i int) any { return res.Results[i] }), nil
		}},
		{"DeleteNodes", "DeleteNodes", 19, []int{9, 9, 1}, true, true, func(n int) ([]any, error) {
			res, err := c.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: repeat(n, func(i int) *ua.DeleteNodesItem { return &ua.DeleteNodesItem{NodeID: nodeIDs(n)[i]} })})
			if err != nil {
				return nil, err
			}
			return statuses(res.Results), nil
		}},
		{"AddReferences", "AddReferences", 19, []int{9, 9, 1}, true, true, func(n int) ([]any, error) {
			res, err := c.AddReferences(ctx, &ua.AddReferencesRequest{ReferencesToAdd: repeat(n, ref)})
			if err != nil {
				return nil, err
			}
			return statuses(res.Results), nil
		}},
		{"DeleteReferences", "DeleteReferences", 19, []int{9, 9, 1}, true, true, func(n int) ([]any, error) {
			res, err := c.DeleteReferences(ctx, &ua.DeleteReferencesRequest{ReferencesToDelete: repeat(n, func(i int) *ua.DeleteReferencesItem {
				return &ua.DeleteReferencesItem{SourceNodeID: nodeIDs(n)[i], ReferenceTypeID: ua.NewTwoByteNodeID(35), TargetNodeID: ua.NewTwoByteExpandedNodeID(1)}
			})})
			if err != nil {
				return nil, err
			}
			return statuses(res.Results), nil
		}},
		{"HistoryReadRawModified", "HistoryRead", 7, []int{3, 3, 1}, false, true, func(n int) ([]any, error) {
			return histRead(c.HistoryReadRawModified(ctx, hist(n), &ua.ReadRawModifiedDetails{}))
		}},
		{"HistoryReadAtTime", "HistoryRead", 7, []int{3, 3, 1}, false, true, func(n int) ([]any, error) {
			return histRead(c.HistoryReadAtTime(ctx, hist(n), &ua.ReadAtTimeDetails{}))
		}},
		{"HistoryReadAnnotations", "HistoryRead", 7, []int{3, 3, 1}, false, true, func(n int) ([]any, error) {
			return histRead(c.HistoryReadAnnotations(ctx, hist(n), &ua.ReadAnnotationDataDetails{}))
		}},
		{"HistoryReadEvent", "HistoryRead", 9, []int{4, 4, 1}, false, true, func(n int) ([]any, error) {
			return histRead(c.HistoryReadEvent(ctx, hist(n), &ua.ReadEventDetails{Filter: &ua.EventFilter{WhereClause: &ua.ContentFilter{}}}))
		}},
		{"HistoryUpdateData", "HistoryUpdate", 11, []int{5, 5, 1}, true, true, func(n int) ([]any, error) {
			return histUpdate(c.HistoryUpdateData(ctx, repeat(n, func(i int) *ua.UpdateDataDetails { return &ua.UpdateDataDetails{NodeID: nodeIDs(n)[i]} })...))
		}},
		{"HistoryUpdateStructureData", "HistoryUpdate", 11, []int{5, 5, 1}, true, true, func(n int) ([]any, error) {
			return histUpdate(c.HistoryUpdateStructureData(ctx, repeat(n, func(i int) *ua.UpdateStructureDataDetails {
				return &ua.UpdateStructureDataDetails{NodeID: nodeIDs(n)[i]}
			})...))
		}},
		{"HistoryDeleteRawModified", "HistoryUpdate", 11, []int{5, 5, 1}, true, true, func(n int) ([]any, error) {
			return histUpdate(c.HistoryDeleteRawModified(ctx, repeat(n, func(i int) *ua.DeleteRawModifiedDetails { return &ua.DeleteRawModifiedDetails{NodeID: nodeIDs(n)[i]} })...))
		}},
		{"HistoryDeleteAtTime", "HistoryUpdate", 11, []int{5, 5, 1}, true, true, func(n int) ([]any, error) {
			return histUpdate(c.HistoryDeleteAtTime(ctx, repeat(n, func(i int) *ua.DeleteAtTimeDetails { return &ua.DeleteAtTimeDetails{NodeID: nodeIDs(n)[i]} })...))
		}},
		{"HistoryUpdateEvents", "HistoryUpdate", 13, []int{6, 6, 1}, true, true, func(n int) ([]any, error) {
			return histUpdate(c.HistoryUpdateEvents(ctx, repeat(n, func(i int) *ua.UpdateEventDetails {
				return &ua.UpdateEventDetails{NodeID: nodeIDs(n)[i], Filter: &ua.EventFilter{WhereClause: &ua.ContentFilter{}}}
			})...))
		}},
		{"HistoryDeleteEvents", "HistoryUpdate", 13, []int{6, 6, 1}, true, true, func(n int) ([]any, error) {
			return histUpdate(c.HistoryDeleteEvents(ctx, repeat(n, func(i int) *ua.DeleteEventDetails { return &ua.DeleteEventDetails{NodeID: nodeIDs(n)[i]} })...))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l.fail("", 0, false)
			got, err := tc.call(tc.n)
			require.NoError(t, err)
			require.Equal(t, tc.sizes, l.take(tc.service))
			if tc.service != "HistoryUpdate" {
				require.Equal(t, names(tc.n), l.operations(tc.service), "the operations in order")
			}
			if tc.results {
				require.Len(t, got, tc.n)
			}
			if tc.numbered {
				for i := range got[1:] {
					require.Equal(t, got[i].(ua.StatusCode)+1, got[i+1], "the results in order")
				}
			}

			// Within the limit the request goes whole.
			_, err = tc.call(tc.sizes[0])
			require.NoError(t, err)
			require.Equal(t, tc.sizes[:1], l.take(tc.service))

			l.fail(tc.service, 2, false)
			_, err = tc.call(tc.n)
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			require.Equal(t, tc.sizes[:2], l.take(tc.service), "nothing is sent after a failure")
			if !tc.results {
				return
			}
			l.fail(tc.service, 2, true)
			_, err = tc.call(tc.n)
			require.ErrorIs(t, err, ua.StatusBadUnknownResponse)
		})
	}
}

// TestHonourOperationLimits_Processed: the AggregateType list of a split
// HistoryRead processed is split with the nodes, "a corresponding number of
// entries are required" (OPC 10000-11 §6.5.4.2); a list that does not match
// goes as it is, for the server to refuse.
func TestHonourOperationLimits_Processed(t *testing.T) {
	t.Parallel()
	l, url := newLimitServer(t)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx := context.Background()
	nodes := repeat(5, func(i int) *ua.HistoryReadValueID { return &ua.HistoryReadValueID{NodeID: nodeIDs(5)[i]} })
	details := &ua.ReadProcessedDetails{AggregateType: repeat(5, func(i int) *ua.NodeID { return ua.NewNumericNodeID(0, uint32(2340+i)) })}
	_, err := c.HistoryReadProcessed(ctx, nodes, details)
	require.NoError(t, err)
	require.Equal(t, []int{3, 2}, l.take("HistoryRead"))
	require.Equal(t, []string{"n0 2340 of 3", "n1 2341 of 3", "n2 2342 of 3", "n3 2343 of 2", "n4 2344 of 2"}, l.operations("HistoryRead"))
	require.Len(t, details.AggregateType, 5, "the details of the caller are not changed")

	details.AggregateType = append(details.AggregateType, ua.NewNumericNodeID(0, 2345))
	_, err = c.HistoryReadProcessed(ctx, nodes, details)
	require.NoError(t, err)
	require.Equal(t, []int{5}, l.take("HistoryRead"))
}

// TestHonourOperationLimits_Undo: what the requests before a failed one left
// on the server, and the caller does not get, is undone: registered nodes,
// Browse and history continuation points, and monitored items.
func TestHonourOperationLimits_Undo(t *testing.T) {
	t.Parallel()
	l, url := newLimitServer(t)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx := context.Background()

	browse := &ua.BrowseRequest{NodesToBrowse: repeat(5, func(i int) *ua.BrowseDescription { return &ua.BrowseDescription{NodeID: nodeIDs(5)[i]} })}
	browseNext := &ua.BrowseNextRequest{ContinuationPoints: repeat(5, func(i int) []byte { return []byte(names(5)[i]) })}
	hist := repeat(7, func(i int) *ua.HistoryReadValueID { return &ua.HistoryReadValueID{NodeID: nodeIDs(7)[i]} })

	for _, undoFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("undo fails %v", undoFails), func(t *testing.T) {
			fail := func(service string, at int, undo string) {
				l.fail(service, at, false)
				if undoFails {
					l.mu.Lock()
					l.failAt[undo] = 1
					l.mu.Unlock()
				}
			}
			fail("RegisterNodes", 3, "UnregisterNodes")
			_, err := c.RegisterNodes(ctx, &ua.RegisterNodesRequest{NodesToRegister: nodeIDs(15)})
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			if !undoFails {
				require.Equal(t, repeat(14, func(i int) string { return fmt.Sprintf("reg-n%d", i) }), l.operations("UnregisterNodes"))
			}

			fail("Browse", 3, "BrowseRelease")
			_, err = c.Browse(ctx, browse)
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			if !undoFails {
				require.Equal(t, []string{"cp-n0", "cp-n1", "cp-n2", "cp-n3"}, l.operations("BrowseRelease"))
				require.Equal(t, []int{2, 2}, l.take("BrowseRelease"), "within MaxNodesPerBrowse")
			}

			fail("BrowseNext", 2, "BrowseRelease")
			_, err = c.BrowseNext(ctx, browseNext)
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			if !undoFails {
				require.Equal(t, []string{"next-n0"}, l.operations("BrowseRelease"))
			}

			fail("HistoryRead", 2, "HistoryRelease")
			_, err = c.HistoryReadRawModified(ctx, hist, &ua.ReadRawModifiedDetails{})
			require.ErrorIs(t, err, ua.StatusBadInternalError)
			if !undoFails {
				require.Equal(t, []string{"n0+cp"}, l.operations("HistoryRelease"))
			}
		})
	}

	// Nothing to undo after a first request that fails, and a split release
	// has no results.
	l.fail("Browse", 1, false)
	_, err := c.Browse(ctx, browse)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Empty(t, l.take("BrowseRelease"))

	l.fail("", 0, false)
	released, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ReleaseContinuationPoints: true, ContinuationPoints: browseNext.ContinuationPoints})
	require.NoError(t, err)
	require.Empty(t, released.Results)
	require.Equal(t, []int{2, 2, 1}, l.take("BrowseRelease"))
	l.fail("BrowseRelease", 2, false)
	_, err = c.BrowseNext(ctx, &ua.BrowseNextRequest{ReleaseContinuationPoints: true, ContinuationPoints: browseNext.ContinuationPoints})
	require.ErrorIs(t, err, ua.StatusBadInternalError)

	// Without continuation points in the first responses nothing is
	// released: a release that fails is not released again.
	l.fail("HistoryRelease", 2, false)
	_, err = c.HistoryReleaseContinuationPoints(ctx, &ua.ReadRawModifiedDetails{}, hist...)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Equal(t, []int{3, 3}, l.take("HistoryRelease"))
}

// TestHonourOperationLimits_MonitoredItems: the MonitoredItem services are
// split by MaxMonitoredItemsPerCall, SetTriggering by the sum of its links
// with the links to remove first, and a failure leaves the subscription with
// what the requests before it changed.
func TestHonourOperationLimits_MonitoredItems(t *testing.T) {
	t.Parallel()
	l, url := newLimitServer(t)
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	ctx := context.Background()
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: time.Hour}, make(chan *opcua.PublishNotificationData, 8))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })

	items := repeat(23, func(i int) *ua.MonitoredItemCreateRequest {
		return opcua.NewMonitoredItemCreateRequestWithDefaults(nodeIDs(23)[i], ua.AttributeIDValue, uint32(i))
	})
	items[3].ItemToMonitor.NodeID = ua.NewStringNodeID(1, "bad")

	// The items of the requests before a failed one are deleted.
	l.fail("Monitor", 3, false)
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, items...)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Equal(t, []int{10, 10, 3}, l.take("Monitor"))
	require.Equal(t, []int{10, 9}, l.take("Delete"), "all but the item that was not created")
	l.fail("Monitor", 3, false)
	l.mu.Lock()
	l.failAt["Delete"] = 1
	l.mu.Unlock()
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, items...)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Equal(t, []int{10}, l.take("Delete"))

	// Nothing created: nothing to delete.
	l.fail("Monitor", 2, false)
	bad := repeat(11, func(i int) *ua.MonitoredItemCreateRequest { return items[3] })
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, bad...)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	require.Empty(t, l.take("Delete"))

	l.fail("", 0, false)
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, items...)
	require.NoError(t, err)
	require.Equal(t, []int{10, 10, 3}, l.take("Monitor"))
	var ids []uint32
	for i, r := range res.Results {
		if i != 3 {
			require.Equal(t, uint32(100+i), r.MonitoredItemID)
			ids = append(ids, r.MonitoredItemID)
		}
	}
	want := repeat(len(ids), func(i int) string { return fmt.Sprint(ids[i]) })

	modify := repeat(len(ids), func(i int) *ua.MonitoredItemModifyRequest {
		return &ua.MonitoredItemModifyRequest{MonitoredItemID: ids[i], RequestedParameters: &ua.MonitoringParameters{ClientHandle: uint32(i), Filter: ua.NewExtensionObject(nil)}}
	})
	mod, err := sub.ModifyMonitoredItems(ctx, ua.TimestampsToReturnBoth, modify...)
	require.NoError(t, err)
	require.Len(t, mod.Results, len(ids))
	require.Equal(t, []int{10, 10, 2}, l.take("Modify"))
	require.Equal(t, want, l.operations("Modify"))
	l.fail("Modify", 2, false)
	_, err = sub.ModifyMonitoredItems(ctx, ua.TimestampsToReturnBoth, modify...)
	require.ErrorIs(t, err, ua.StatusBadInternalError)

	mode, err := sub.SetMonitoringMode(ctx, ua.MonitoringModeSampling, ids...)
	require.NoError(t, err)
	require.Len(t, mode.Results, len(ids))
	require.Equal(t, []int{10, 10, 2}, l.take("SetMode"))
	require.Equal(t, want, l.operations("SetMode"))
	l.fail("SetMode", 2, true)
	_, err = sub.SetMonitoringMode(ctx, ua.MonitoringModeSampling, ids...)
	require.ErrorIs(t, err, ua.StatusBadUnknownResponse)

	// 13 links to add and 12 to remove of the triggering item: ten at a
	// time, the links to remove first, in one request with two kinds.
	add, remove := ids[1:14], ids[9:21]
	var links []string
	for _, id := range remove {
		links = append(links, fmt.Sprint("-", id))
	}
	for _, id := range add {
		links = append(links, fmt.Sprint("+", id))
	}
	trig, err := sub.SetTriggering(ctx, ids[0], add, remove)
	require.NoError(t, err)
	require.Len(t, trig.AddResults, 13)
	require.Len(t, trig.RemoveResults, 12)
	require.NotNil(t, trig.ResponseHeader)
	require.Equal(t, []int{10, 10, 5}, l.take("Trigger"))
	require.Equal(t, links, l.operations("Trigger"))
	for _, at := range []int{1, 3} { // too few results to remove, to add
		l.fail("Trigger", at, true)
		_, err = sub.SetTriggering(ctx, ids[0], add, remove)
		require.ErrorIs(t, err, ua.StatusBadUnknownResponse)
	}
	l.fail("Trigger", 2, false)
	_, err = sub.SetTriggering(ctx, ids[0], add, remove)
	require.ErrorIs(t, err, ua.StatusBadInternalError)

	// The items of the first request are gone, those after it are not.
	l.fail("Delete", 2, false)
	_, err = sub.Unmonitor(ctx, ids...)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	_, err = sub.SetMonitoringMode(ctx, ua.MonitoringModeReporting, ids[9])
	require.ErrorContains(t, err, "unknown monitored item id")
	l.fail("", 0, false)
	_, err = sub.SetMonitoringMode(ctx, ua.MonitoringModeReporting, ids[10])
	require.NoError(t, err)
	del, err := sub.Unmonitor(ctx, ids[10:]...)
	require.NoError(t, err)
	require.Len(t, del.Results, 12)
	require.Equal(t, []int{10, 2}, l.take("Delete"))
}

// TestHonourOperationLimits_Recreate: a subscription with more items, and an
// item with more triggering links, than MaxMonitoredItemsPerCall is created
// again on a server that enforces the limit.
//
// Regression: the recreation sent all items in one request, the server
// refused it with Bad_TooManyOperations, and the subscription never reported
// again.
func TestHonourOperationLimits_Recreate(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t, server.WithOperationLimits(server.OperationalLimits{MaxMonitoredItemsPerCall: 2}))
	ns := server.NewNodeNameSpace(srv, "urn:test:recreate")
	root, err := srv.Namespace(0)
	require.NoError(t, err)
	root.Objects().AddRef(ns.Objects(), id.HasComponent, true)
	counter := &requestCounter{}
	c := connectCovClient(t, url, opcua.WithMetrics(counter))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	notify := make(chan *opcua.PublishNotificationData, 64)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, notify)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	var items []*ua.MonitoredItemCreateRequest
	var nodes []*ua.NodeID
	for i := range 6 {
		n := ns.AddNewVariableStringNode(fmt.Sprintf("v%d", i), int32(0))
		ns.Objects().AddRef(n, id.HasComponent, true)
		nodes = append(nodes, n.ID())
		item := opcua.NewMonitoredItemCreateRequestWithDefaults(n.ID(), ua.AttributeIDValue, uint32(i))
		if i > 0 { // reported with the first one only
			item.MonitoringMode = ua.MonitoringModeSampling
		}
		items = append(items, item)
	}
	res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, items...)
	require.NoError(t, err)
	var ids []uint32
	for _, r := range res.Results {
		require.Equal(t, ua.StatusOK, r.StatusCode)
		ids = append(ids, r.MonitoredItemID)
	}
	require.Equal(t, 3, counter.take("CreateMonitoredItems"))
	trig, err := sub.SetTriggering(ctx, ids[0], ids[1:], nil)
	require.NoError(t, err)
	require.Equal(t, make([]ua.StatusCode, 5), trig.AddResults)
	require.Equal(t, 3, counter.take("SetTriggering"))

	require.NoError(t, c.TestingRecreateSubscription(ctx, sub.SubscriptionID))
	require.Equal(t, 3, counter.take("CreateMonitoredItems"))
	require.Equal(t, 3, counter.take("SetTriggering"))

	for i, n := range append(nodes[1:len(nodes):len(nodes)], nodes[0]) {
		st, err := c.WriteValue(ctx, n, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(10 + i))})
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, st)
	}
	got := map[uint32]bool{}
	for len(got) < len(items) {
		select {
		case msg := <-notify:
			if dcn, ok := msg.Value.(*ua.DataChangeNotification); ok {
				for _, it := range dcn.MonitoredItems {
					if it.Value.Value.Value().(int32) >= 10 {
						got[it.ClientHandle] = true
					}
				}
			}
		case <-ctx.Done():
			t.Fatalf("reported after the recreation: %v", got)
		}
	}
}

// TestHonourOperationLimits_LimitsRefusedInParts: a server that refuses the
// limits together and in parts of its MaxNodesPerRead gets the request whole.
func TestHonourOperationLimits_LimitsRefusedInParts(t *testing.T) {
	t.Parallel()
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.ReadRequestEncodingDefaultBinary: handle(func(r *ua.ReadRequest) (ua.Response, error) {
			limits := r.NodesToRead[0].NodeID.Namespace() == 0
			if limits && len(r.NodesToRead) > 1 {
				return nil, ua.StatusBadTooManyOperations
			}
			return &ua.ReadResponse{ResponseHeader: okHeader(r), Results: repeat(len(r.NodesToRead), func(int) *ua.DataValue { return valueDV(uint32(2)) })}, nil
		}),
	}, server.WithOperationLimits(server.OperationalLimits{}))
	c := connectCovClient(t, url, opcua.SkipNamespaceUpdate())
	res, err := c.Read(context.Background(), &ua.ReadRequest{NodesToRead: repeat(3, func(i int) *ua.ReadValueID { return &ua.ReadValueID{NodeID: nodeIDs(3)[i]} })})
	require.NoError(t, err)
	require.Len(t, res.Results, 3)
}
