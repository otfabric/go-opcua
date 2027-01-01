// SPDX-License-Identifier: MIT

package opcua

import (
	"context"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/reqhandle"
	"github.com/otfabric/go-opcua/ua"
)

// operationLimits are the OperationLimits of a server the client honours
// (OPC 10000-5 §6.3.11, OperationLimitsType): the largest number of
// operations of one request. 0 is no limit: the Properties are Optional, and
// "Any operational limits Property that is provided shall have a non zero
// value". MaxNodesPerMethodCall is not among them: Call sends one Method.
type operationLimits struct {
	// read is MaxNodesPerRead, "the maximum size of the nodesToRead array
	// when a Client calls the Read Service".
	read uint32
	// write is MaxNodesPerWrite, the maximum size of nodesToWrite.
	write uint32
	// browse is MaxNodesPerBrowse, the maximum size of nodesToBrowse of
	// Browse and of continuationPoints of BrowseNext.
	browse uint32
	// historyReadData is MaxNodesPerHistoryReadData, of HistoryRead "using
	// the historyReadDetails RAW, PROCESSED, MODIFIED, or ATTIME".
	historyReadData uint32
	// historyReadEvents is MaxNodesPerHistoryReadEvents, of HistoryRead
	// "using the historyReadDetails EVENTS".
	historyReadEvents uint32
	// historyUpdateData is MaxNodesPerHistoryUpdateData, the maximum size of
	// historyUpdateDetails.
	historyUpdateData uint32
	// historyUpdateEvents is MaxNodesPerHistoryUpdateEvents.
	historyUpdateEvents uint32
	// registerNodes is MaxNodesPerRegisterNodes, of RegisterNodes and
	// UnregisterNodes.
	registerNodes uint32
	// translate is MaxNodesPerTranslateBrowsePathsToNodeIds.
	translate uint32
	// nodeManagement is MaxNodesPerNodeManagement, of AddNodes,
	// AddReferences, DeleteNodes and DeleteReferences.
	nodeManagement uint32
	// monitoredItems is MaxMonitoredItemsPerCall, of CreateMonitoredItems,
	// ModifyMonitoredItems, SetMonitoringMode and DeleteMonitoredItems, and
	// "the maximum size of the sum of the linksToAdd and linksToRemove
	// arrays when a Client calls the SetTriggering Service".
	monitoredItems uint32
}

// operationLimitNodes are the Properties operationLimits is read from, in the
// order of its fields.
var operationLimitNodes = []uint32{
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerWrite,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerBrowse,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryReadData,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryReadEvents,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryUpdateData,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerHistoryUpdateEvents,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRegisterNodes,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerTranslateBrowsePathsToNodeIDs,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerNodeManagement,
	id.ServerServerCapabilitiesOperationLimitsMaxMonitoredItemsPerCall,
}

// sessionOperationLimits are the operationLimits read in a session.
type sessionOperationLimits struct {
	session *Session
	limits  operationLimits
}

// operationLimits returns the OperationLimits of the server for a request of
// n operations. The ConformanceUnit Base Info Client Honour Operation Limits
// of OPC 10000-7: "The Client shall honour Server limits described in
// ServerCapabilites Object of Server".
//
// The limits are read once per session, by the first request that has more
// than one operation: a request of one operation is within any limit. A
// server that does not expose a limit, or a Read of them that fails, gives
// no limit; a Read that fails is tried again by the next request.
func (c *Client) operationLimits(ctx context.Context, n int) operationLimits {
	s := c.Session()
	if n <= 1 || s == nil {
		return operationLimits{}
	}
	if l := c.opLimits.Load(); l != nil && l.session == s {
		return l.limits
	}
	limits, err := c.readOperationLimits(ctx)
	if err != nil {
		c.cfg.logger.Debug("reading the OperationLimits failed, sending the request whole", "error", err)
		return operationLimits{}
	}
	c.opLimits.Store(&sessionOperationLimits{session: s, limits: limits})
	return limits
}

// readOperationLimits reads the OperationLimits Properties in one Read, or,
// when the server takes fewer than all of them in one Read, MaxNodesPerRead
// first and the others in Reads of at most that many, one by one without it.
// It sends the Read directly, not with Client.Read, which would ask for the
// limits again.
func (c *Client) readOperationLimits(ctx context.Context) (operationLimits, error) {
	// Cancel is for the request that asks for the limits, not for this one.
	ctx = reqhandle.Without(ctx)
	values := make([]uint32, len(operationLimitNodes))
	read := func(nodes []uint32, into []uint32) error {
		rvs := make([]*ua.ReadValueID, len(nodes))
		for i, n := range nodes {
			rvs[i] = &ua.ReadValueID{NodeID: ua.NewNumericNodeID(0, n), AttributeID: ua.AttributeIDValue, DataEncoding: &ua.QualifiedName{}}
		}
		res, err := send[ua.ReadResponse](ctx, c, &ua.ReadRequest{NodesToRead: rvs, TimestampsToReturn: ua.TimestampsToReturnNeither})
		if err != nil {
			return err
		}
		if err := resultCount(len(res.Results), len(nodes), "OperationLimits"); err != nil {
			return err
		}
		for i, dv := range res.Results {
			// A Property the server does not have is no limit.
			if v, ok := dv.Value.Value().(uint32); ok && dv.Status == ua.StatusOK {
				into[i] = v
			}
		}
		return nil
	}
	err := read(operationLimitNodes, values)
	if errors.Is(err, ua.StatusBadTooManyOperations) {
		if err = read(operationLimitNodes[:1], values[:1]); err == nil {
			for _, b := range chunks(len(values)-1, max(values[0], 1)) {
				if err = read(operationLimitNodes[1+b[0]:1+b[1]], values[1+b[0]:1+b[1]]); err != nil {
					break
				}
			}
		}
	}
	if err != nil {
		return operationLimits{}, err
	}
	return operationLimits{
		read:                values[0],
		write:               values[1],
		browse:              values[2],
		historyReadData:     values[3],
		historyReadEvents:   values[4],
		historyUpdateData:   values[5],
		historyUpdateEvents: values[6],
		registerNodes:       values[7],
		translate:           values[8],
		nodeManagement:      values[9],
		monitoredItems:      values[10],
	}, nil
}

// chunks returns the bounds [lo, hi) of the requests that n operations are
// split into under limit: one request when limit is 0 or not exceeded.
func chunks(n int, limit uint32) [][2]int {
	size := int(limit)
	if size <= 0 || n <= size {
		return [][2]int{{0, n}}
	}
	out := make([][2]int, 0, (n+size-1)/size)
	for lo := 0; lo < n; lo += size {
		out = append(out, [2]int{lo, min(lo+size, n)})
	}
	return out
}

// chunkHeader is the RequestHeader of one of the requests a request is split
// into: a copy, so that the requests do not share it.
func chunkHeader(h *ua.RequestHeader) *ua.RequestHeader {
	if h == nil {
		return nil
	}
	cp := *h
	return &cp
}

// joinedHeader is the ResponseHeader of the responses of the requests one
// request was split into: that of the first, with the string tables of all.
type joinedHeader struct {
	header *ua.ResponseHeader
}

// add adds the header of a response and returns the offset of its strings in
// the joined string table.
func (j *joinedHeader) add(h *ua.ResponseHeader) int32 {
	if j.header == nil {
		cp := ua.ResponseHeader{}
		if h != nil {
			cp = *h
		}
		cp.StringTable = append([]string(nil), cp.StringTable...)
		j.header = &cp
		return 0
	}
	if h == nil {
		return 0
	}
	offset := int32(len(j.header.StringTable))
	j.header.StringTable = append(j.header.StringTable, h.StringTable...)
	return offset
}

// joinedDiags are the DiagnosticInfos of one list of operations, of the
// responses of the requests one request was split into.
type joinedDiags struct {
	diags []*ua.DiagnosticInfo
	n     int // operations so far
}

// add adds the DiagnosticInfos of a response for ops operations, whose
// string table starts at offset. The list of a response "is empty if
// diagnostics information was not requested in the request header or if no
// diagnostic information was encountered in processing of the request" (OPC
// 10000-4 §5.11.2.2): a response without DiagnosticInfos gets an empty
// DiagnosticInfo per operation when another response has some.
func (j *joinedDiags) add(diags []*ua.DiagnosticInfo, ops int, offset int32) {
	if len(diags) > 0 || len(j.diags) > 0 {
		for len(j.diags) < j.n {
			j.diags = append(j.diags, &ua.DiagnosticInfo{})
		}
		for _, d := range diags {
			j.diags = append(j.diags, shiftDiagnosticInfo(d, offset, 0))
		}
		for len(j.diags) < j.n+ops {
			j.diags = append(j.diags, &ua.DiagnosticInfo{})
		}
	}
	j.n += ops
}

// shiftDiagnosticInfo returns a copy of d whose string table indexes are
// offset further: the DiagnosticInfo of a response whose string table is
// appended after offset strings of other responses (OPC 10000-4 §7.12, the
// members are indexes into the stringTable of the ResponseHeader).
func shiftDiagnosticInfo(d *ua.DiagnosticInfo, offset int32, depth int) *ua.DiagnosticInfo {
	if d == nil || offset == 0 {
		return d
	}
	cp := *d
	shift := func(flag uint8, idx *int32) {
		if cp.Has(flag) && *idx >= 0 {
			*idx += offset
		}
	}
	shift(ua.DiagnosticInfoSymbolicID, &cp.SymbolicID)
	shift(ua.DiagnosticInfoNamespaceURI, &cp.NamespaceURI)
	shift(ua.DiagnosticInfoLocalizedText, &cp.LocalizedText)
	shift(ua.DiagnosticInfoLocale, &cp.Locale)
	if cp.Has(ua.DiagnosticInfoInnerDiagnosticInfo) && depth < maxShiftDepth {
		cp.InnerDiagnosticInfo = shiftDiagnosticInfo(cp.InnerDiagnosticInfo, offset, depth+1)
	}
	return &cp
}

// maxShiftDepth bounds the InnerDiagnosticInfo chain shiftDiagnosticInfo
// follows, as ua.DiagnosticInfo.Resolve does.
const maxShiftDepth = 32

// responseFields are the parts of a response the split requests are joined
// in: pointers to the header, the results and the DiagnosticInfos, the last
// nil for a response without them.
type responseFields[R any] struct {
	header  **ua.ResponseHeader
	results *[]R
	diags   *[]*ua.DiagnosticInfo
}

// sendSplit sends the parts bounds of a request with part, one after the
// other, and returns their responses joined as one, with the results in the
// order of the operations. One part is sent and returned as it is. A part
// that fails, or that has another number of results than operations, fails
// the request: undo, when not nil, gets the joined responses of the parts
// before it, when there are any, to undo what they left on the server.
// changes tells that the request is not repeatable: a failure after the first
// part that is not undone, or a wrong number of results, then leaves what the
// server did unknown to the caller.
func sendSplit[Res, R any](bounds [][2]int, what string, fields func(*Res) responseFields[R], part func(lo, hi int) (*Res, error), undo func(*Res), changes bool) (*Res, error) {
	if len(bounds) == 1 {
		return part(bounds[0][0], bounds[0][1])
	}
	var header joinedHeader
	var diags joinedDiags
	out := new(Res)
	of := fields(out)
	for i, b := range bounds {
		res, err := part(b[0], b[1])
		answered := err == nil
		if answered {
			err = resultCount(len(*fields(res).results), b[1]-b[0], what)
		}
		if err != nil {
			if changes && (answered || i > 0 && undo == nil) {
				err = unknownOutcome(err)
			}
			if undo != nil && i > 0 {
				undo(out)
			}
			return nil, err
		}
		f := fields(res)
		offset := header.add(*f.header)
		*of.header = header.header
		*of.results = append(*of.results, *f.results...)
		if f.diags != nil {
			diags.add(*f.diags, b[1]-b[0], offset)
			*of.diags = diags.diags
		}
	}
	return out, nil
}

// undoContext is the context of a request that undoes what earlier requests
// left on the server: it outlives a done ctx, for the time of one request.
func (c *Client) undoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), c.cfg.sechan.RequestTimeout)
}

// readChunks sends the parts bounds of a Read request with read.
func (c *Client) readChunks(req *ua.ReadRequest, bounds [][2]int, read func(*ua.ReadRequest) (*ua.ReadResponse, error)) (*ua.ReadResponse, error) {
	return sendSplit(bounds, "nodes to read",
		func(r *ua.ReadResponse) responseFields[*ua.DataValue] {
			return responseFields[*ua.DataValue]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.ReadResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.NodesToRead = req.NodesToRead[lo:hi]
			return read(&part)
		}, nil, false)
}

// writeChunks is Write for a request with more operations than
// MaxNodesPerWrite.
func (c *Client) writeChunks(ctx context.Context, req *ua.WriteRequest, bounds [][2]int) (*ua.WriteResponse, error) {
	return sendSplit(bounds, "nodes to write",
		func(r *ua.WriteResponse) responseFields[ua.StatusCode] {
			return responseFields[ua.StatusCode]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.WriteResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.NodesToWrite = req.NodesToWrite[lo:hi]
			return send[ua.WriteResponse](ctx, c, &part)
		}, nil, true)
}

// browseChunks is Browse for a request with more operations than
// MaxNodesPerBrowse. When one of the requests fails, the continuation points
// of the requests before it are released: the caller does not get them.
func (c *Client) browseChunks(ctx context.Context, req *ua.BrowseRequest, bounds [][2]int) (*ua.BrowseResponse, error) {
	return sendSplit(bounds, "nodes to browse",
		func(r *ua.BrowseResponse) responseFields[*ua.BrowseResult] {
			return responseFields[*ua.BrowseResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.BrowseResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.NodesToBrowse = req.NodesToBrowse[lo:hi]
			return c.sendBrowse(ctx, &part)
		},
		func(done *ua.BrowseResponse) { c.releaseBrowse(ctx, done.Results) }, false)
}

// browseNextChunks is BrowseNext for a request with more continuation points
// than MaxNodesPerBrowse. A failure releases as with browseChunks. When req
// releases the points, "the results and diagnosticInfos arrays are empty"
// (OPC 10000-4 §5.9.3.2), so there is no result per point to join.
func (c *Client) browseNextChunks(ctx context.Context, req *ua.BrowseNextRequest, bounds [][2]int) (*ua.BrowseNextResponse, error) {
	if req.ReleaseContinuationPoints {
		var header joinedHeader
		for _, b := range bounds {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.ContinuationPoints = req.ContinuationPoints[b[0]:b[1]]
			res, err := c.sendBrowseNext(ctx, &part)
			if err != nil {
				return nil, err
			}
			header.add(res.ResponseHeader)
		}
		return &ua.BrowseNextResponse{ResponseHeader: header.header}, nil
	}
	return sendSplit(bounds, "continuation points",
		func(r *ua.BrowseNextResponse) responseFields[*ua.BrowseResult] {
			return responseFields[*ua.BrowseResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.BrowseNextResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.ContinuationPoints = req.ContinuationPoints[lo:hi]
			return c.sendBrowseNext(ctx, &part)
		},
		func(done *ua.BrowseNextResponse) { c.releaseBrowse(ctx, done.Results) }, false)
}

// releaseBrowse releases the continuation points of results, best effort
// (releaseContinuationPoints TRUE: "passed continuationPoints shall be reset
// to free resources in the Server", OPC 10000-4 §5.9.3.2).
func (c *Client) releaseBrowse(ctx context.Context, results []*ua.BrowseResult) {
	var cps [][]byte
	for _, r := range results {
		if r != nil && len(r.ContinuationPoint) > 0 {
			cps = append(cps, r.ContinuationPoint)
		}
	}
	if len(cps) == 0 {
		return
	}
	ctx, cancel := c.undoContext(ctx)
	defer cancel()
	if _, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ReleaseContinuationPoints: true, ContinuationPoints: cps}); err != nil {
		c.cfg.logger.Debug("releasing the continuation points of a failed Browse failed", "error", err)
	}
}

// registerChunks is RegisterNodes for a request with more nodes than
// MaxNodesPerRegisterNodes. When one of the requests fails, the nodes of the
// requests before it are unregistered: the caller does not get their
// NodeIds.
func (c *Client) registerChunks(ctx context.Context, req *ua.RegisterNodesRequest, bounds [][2]int) (*ua.RegisterNodesResponse, error) {
	return sendSplit(bounds, "nodes to register",
		func(r *ua.RegisterNodesResponse) responseFields[*ua.NodeID] {
			return responseFields[*ua.NodeID]{&r.ResponseHeader, &r.RegisteredNodeIDs, nil}
		},
		func(lo, hi int) (*ua.RegisterNodesResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.NodesToRegister = req.NodesToRegister[lo:hi]
			return c.sendRegister(ctx, &part)
		},
		func(done *ua.RegisterNodesResponse) {
			ctx, cancel := c.undoContext(ctx)
			defer cancel()
			if _, err := c.UnregisterNodes(ctx, &ua.UnregisterNodesRequest{NodesToUnregister: done.RegisteredNodeIDs}); err != nil {
				c.cfg.logger.Debug("unregistering the nodes of a failed RegisterNodes failed", "error", err)
			}
		}, false)
}

// unregisterChunks is UnregisterNodes for a request with more nodes than
// MaxNodesPerRegisterNodes. Its response has no results.
func (c *Client) unregisterChunks(ctx context.Context, req *ua.UnregisterNodesRequest, bounds [][2]int) (*ua.UnregisterNodesResponse, error) {
	var header joinedHeader
	for i, b := range bounds {
		part := *req
		part.RequestHeader = chunkHeader(req.RequestHeader)
		part.NodesToUnregister = req.NodesToUnregister[b[0]:b[1]]
		res, err := c.sendUnregister(ctx, &part)
		if err != nil {
			if i > 0 {
				err = unknownOutcome(err)
			}
			return nil, err
		}
		header.add(res.ResponseHeader)
	}
	return &ua.UnregisterNodesResponse{ResponseHeader: header.header}, nil
}

// translateChunks is TranslateBrowsePathsToNodeIDs for a request with more
// paths than MaxNodesPerTranslateBrowsePathsToNodeIds.
func (c *Client) translateChunks(ctx context.Context, req *ua.TranslateBrowsePathsToNodeIDsRequest, bounds [][2]int) (*ua.TranslateBrowsePathsToNodeIDsResponse, error) {
	return sendSplit(bounds, "browse paths",
		func(r *ua.TranslateBrowsePathsToNodeIDsResponse) responseFields[*ua.BrowsePathResult] {
			return responseFields[*ua.BrowsePathResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.TranslateBrowsePathsToNodeIDsResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.BrowsePaths = req.BrowsePaths[lo:hi]
			return c.sendTranslate(ctx, &part)
		}, nil, false)
}

// addNodesChunks is AddNodes for a request with more nodes than
// MaxNodesPerNodeManagement.
func (c *Client) addNodesChunks(ctx context.Context, req *ua.AddNodesRequest, bounds [][2]int) (*ua.AddNodesResponse, error) {
	return sendSplit(bounds, "nodes to add",
		func(r *ua.AddNodesResponse) responseFields[*ua.AddNodesResult] {
			return responseFields[*ua.AddNodesResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.AddNodesResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.NodesToAdd = req.NodesToAdd[lo:hi]
			return send[ua.AddNodesResponse](ctx, c, &part)
		}, nil, true)
}

// deleteNodesChunks is DeleteNodes for a request with more nodes than
// MaxNodesPerNodeManagement.
func (c *Client) deleteNodesChunks(ctx context.Context, req *ua.DeleteNodesRequest, bounds [][2]int) (*ua.DeleteNodesResponse, error) {
	return sendSplit(bounds, "nodes to delete",
		func(r *ua.DeleteNodesResponse) responseFields[ua.StatusCode] {
			return responseFields[ua.StatusCode]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.DeleteNodesResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.NodesToDelete = req.NodesToDelete[lo:hi]
			return send[ua.DeleteNodesResponse](ctx, c, &part)
		}, nil, true)
}

// addReferencesChunks is AddReferences for a request with more references
// than MaxNodesPerNodeManagement.
func (c *Client) addReferencesChunks(ctx context.Context, req *ua.AddReferencesRequest, bounds [][2]int) (*ua.AddReferencesResponse, error) {
	return sendSplit(bounds, "references to add",
		func(r *ua.AddReferencesResponse) responseFields[ua.StatusCode] {
			return responseFields[ua.StatusCode]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.AddReferencesResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.ReferencesToAdd = req.ReferencesToAdd[lo:hi]
			return send[ua.AddReferencesResponse](ctx, c, &part)
		}, nil, true)
}

// deleteReferencesChunks is DeleteReferences for a request with more
// references than MaxNodesPerNodeManagement.
func (c *Client) deleteReferencesChunks(ctx context.Context, req *ua.DeleteReferencesRequest, bounds [][2]int) (*ua.DeleteReferencesResponse, error) {
	return sendSplit(bounds, "references to delete",
		func(r *ua.DeleteReferencesResponse) responseFields[ua.StatusCode] {
			return responseFields[ua.StatusCode]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.DeleteReferencesResponse, error) {
			part := *req
			part.RequestHeader = chunkHeader(req.RequestHeader)
			part.ReferencesToDelete = req.ReferencesToDelete[lo:hi]
			return send[ua.DeleteReferencesResponse](ctx, c, &part)
		}, nil, true)
}

// sendHistoryRead sends a HistoryRead request, split by
// MaxNodesPerHistoryReadData or MaxNodesPerHistoryReadEvents. When one of the
// requests fails, the continuation points of the requests before it are
// released: the caller does not get them.
func (c *Client) sendHistoryRead(ctx context.Context, req *ua.HistoryReadRequest) (*ua.HistoryReadResponse, error) {
	var details any
	if req.HistoryReadDetails != nil {
		details = req.HistoryReadDetails.Value
	}
	limits := c.operationLimits(ctx, len(req.NodesToRead))
	limit := limits.historyReadData
	switch d := details.(type) {
	case *ua.ReadEventDetails, *ua.ReadEventDetails2, *ua.ReadEventDetailsSorted:
		limit = limits.historyReadEvents
	case *ua.ReadProcessedDetails:
		// "If the array of Aggregates does not match the array of
		// NodesToRead then the Server shall return a StatusCode of
		// Bad_AggregateListMismatch" (OPC 10000-11 §6.5.4.2): there is no
		// splitting a list that does not match.
		if d == nil || len(d.AggregateType) != len(req.NodesToRead) {
			limit = 0
		}
	}
	return sendSplit(chunks(len(req.NodesToRead), limit), "nodes to read history of",
		func(r *ua.HistoryReadResponse) responseFields[*ua.HistoryReadResult] {
			return responseFields[*ua.HistoryReadResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.HistoryReadResponse, error) {
			part := *req
			part.NodesToRead = req.NodesToRead[lo:hi]
			if d, ok := details.(*ua.ReadProcessedDetails); ok && hi-lo < len(req.NodesToRead) {
				pd := *d
				pd.AggregateType = d.AggregateType[lo:hi]
				eo := *req.HistoryReadDetails
				eo.Value = &pd
				part.HistoryReadDetails = &eo
			}
			return send[ua.HistoryReadResponse](ctx, c, &part)
		},
		func(done *ua.HistoryReadResponse) {
			var nodes []*ua.HistoryReadValueID
			for i, r := range done.Results {
				if r != nil && len(r.ContinuationPoint) > 0 {
					n := *req.NodesToRead[i]
					n.ContinuationPoint = r.ContinuationPoint
					nodes = append(nodes, &n)
				}
			}
			c.releaseHistory(ctx, details, nodes...)
		}, false)
}

// sendHistoryUpdate sends a HistoryUpdate request with details, split by
// limit.
func (c *Client) sendHistoryUpdate(ctx context.Context, details []*ua.ExtensionObject, limit func(operationLimits) uint32) (*ua.HistoryUpdateResponse, error) {
	return sendSplit(chunks(len(details), limit(c.operationLimits(ctx, len(details)))), "history updates",
		func(r *ua.HistoryUpdateResponse) responseFields[*ua.HistoryUpdateResult] {
			return responseFields[*ua.HistoryUpdateResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.HistoryUpdateResponse, error) {
			return send[ua.HistoryUpdateResponse](ctx, c, &ua.HistoryUpdateRequest{HistoryUpdateDetails: details[lo:hi]})
		}, nil, true)
}

// historyUpdateDataLimit and historyUpdateEventsLimit are the limits of
// sendHistoryUpdate.
func historyUpdateDataLimit(l operationLimits) uint32   { return l.historyUpdateData }
func historyUpdateEventsLimit(l operationLimits) uint32 { return l.historyUpdateEvents }

// itemChunks are the parts of a request with n MonitoredItems.
func (s *Subscription) itemChunks(ctx context.Context, n int) [][2]int {
	return chunks(n, s.c.operationLimits(ctx, n).monitoredItems)
}

// createItems sends CreateMonitoredItems for items of the subscription subID,
// split by MaxMonitoredItemsPerCall. When one of the requests fails, undo,
// when not nil, gets the response of the requests before it.
func (s *Subscription) createItems(ctx context.Context, subID uint32, ts ua.TimestampsToReturn, items []*ua.MonitoredItemCreateRequest, undo func(*ua.CreateMonitoredItemsResponse)) (*ua.CreateMonitoredItemsResponse, error) {
	return sendSplit(s.itemChunks(ctx, len(items)), "monitored items",
		func(r *ua.CreateMonitoredItemsResponse) responseFields[*ua.MonitoredItemCreateResult] {
			return responseFields[*ua.MonitoredItemCreateResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.CreateMonitoredItemsResponse, error) {
			return send[ua.CreateMonitoredItemsResponse](ctx, s.c, &ua.CreateMonitoredItemsRequest{
				SubscriptionID:     subID,
				TimestampsToReturn: ts,
				ItemsToCreate:      items[lo:hi],
			})
		}, undo, true)
}

// deleteCreatedItems deletes the items of done, best effort: the items of a
// Monitor that failed after it created them.
func (s *Subscription) deleteCreatedItems(ctx context.Context, subID uint32, done *ua.CreateMonitoredItemsResponse) {
	var ids []uint32
	for _, r := range done.Results {
		if r != nil && r.StatusCode == ua.StatusOK {
			ids = append(ids, r.MonitoredItemID)
		}
	}
	ctx, cancel := s.c.undoContext(ctx)
	defer cancel()
	for _, b := range s.itemChunks(ctx, len(ids)) {
		if b[0] == b[1] {
			return
		}
		if _, err := send[ua.DeleteMonitoredItemsResponse](ctx, s.c, &ua.DeleteMonitoredItemsRequest{SubscriptionID: subID, MonitoredItemIDs: ids[b[0]:b[1]]}); err != nil {
			s.c.cfg.logger.Debug("deleting the items of a failed Monitor failed", "sub_id", subID, "error", err)
			return
		}
	}
}

// setTriggering sends SetTriggering for the links of the triggering item
// trigger, split by MaxMonitoredItemsPerCall: "the maximum size of the sum of
// the linksToAdd and linksToRemove arrays" (OPC 10000-5 §6.3.11). "The list
// of linksToRemove is processed before the linksToAdd" (OPC 10000-4
// §5.13.5.2): so are the parts. done, when not nil, gets each part that was
// answered.
func (s *Subscription) setTriggering(ctx context.Context, trigger uint32, add, remove []uint32, done func(add, remove []uint32, res *ua.SetTriggeringResponse)) (*ua.SetTriggeringResponse, error) {
	part := func(add, remove []uint32) (*ua.SetTriggeringResponse, error) {
		// Part 4, 5.13.5.2 SetTriggering Service Parameters
		res, err := send[ua.SetTriggeringResponse](ctx, s.c, &ua.SetTriggeringRequest{
			SubscriptionID:   s.id(),
			TriggeringItemID: s.serverItemIDs([]uint32{trigger})[0],
			LinksToAdd:       s.serverItemIDs(add),
			LinksToRemove:    s.serverItemIDs(remove),
		})
		if err == nil && done != nil {
			done(add, remove, res)
		}
		return res, err
	}
	bounds := s.itemChunks(ctx, len(remove)+len(add))
	if len(bounds) == 1 {
		return part(add, remove)
	}
	var header joinedHeader
	var addDiags, removeDiags joinedDiags
	out := &ua.SetTriggeringResponse{}
	for i, b := range bounds {
		r := remove[min(b[0], len(remove)):min(b[1], len(remove))]
		a := add[max(b[0]-len(remove), 0):max(b[1]-len(remove), 0)]
		res, err := part(a, r)
		if err == nil {
			err = resultCount(len(res.RemoveResults), len(r), "triggering links to remove")
		}
		if err == nil {
			err = resultCount(len(res.AddResults), len(a), "triggering links to add")
		}
		if err != nil {
			if i > 0 || res != nil {
				err = unknownOutcome(err)
			}
			return nil, err
		}
		offset := header.add(res.ResponseHeader)
		out.RemoveResults = append(out.RemoveResults, res.RemoveResults...)
		out.AddResults = append(out.AddResults, res.AddResults...)
		removeDiags.add(res.RemoveDiagnosticInfos, len(r), offset)
		addDiags.add(res.AddDiagnosticInfos, len(a), offset)
	}
	out.ResponseHeader = header.header
	out.RemoveDiagnosticInfos, out.AddDiagnosticInfos = removeDiags.diags, addDiags.diags
	return out, nil
}
