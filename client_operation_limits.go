// SPDX-License-Identifier: MIT

package opcua

import (
	"context"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// operationLimits are the OperationLimits of a server the client honours
// (OPC 10000-5 §6.3.11, OperationLimitsType): the largest number of
// operations of one request. 0 is no limit: the Properties are Optional, and
// "Any operational limits Property that is provided shall have a non zero
// value".
type operationLimits struct {
	// read is MaxNodesPerRead, "the maximum size of the nodesToRead array
	// when a Client calls the Read Service".
	read uint32
	// write is MaxNodesPerWrite, the maximum size of nodesToWrite.
	write uint32
	// browse is MaxNodesPerBrowse, the maximum size of nodesToBrowse of
	// Browse and of continuationPoints of BrowseNext.
	browse uint32
}

// operationLimitNodes are the Properties operationLimits is read from, in the
// order of its fields.
var operationLimitNodes = []uint32{
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerWrite,
	id.ServerServerCapabilitiesOperationLimitsMaxNodesPerBrowse,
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

// readOperationLimits reads the OperationLimits Properties in one Read, or
// one by one when the server takes fewer than all of them in one Read (its
// MaxNodesPerRead is smaller). It sends the Read directly, not with
// Client.Read, which would ask for the limits again.
func (c *Client) readOperationLimits(ctx context.Context) (operationLimits, error) {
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
		for i := range operationLimitNodes {
			if err = read(operationLimitNodes[i:i+1], values[i:i+1]); err != nil {
				break
			}
		}
	}
	if err != nil {
		return operationLimits{}, err
	}
	return operationLimits{read: values[0], write: values[1], browse: values[2]}, nil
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

// mergedResponse collects the responses of the requests one request was split
// into, as one response: the results in the order of the operations, and the
// DiagnosticInfos with the string tables of the responses joined.
type mergedResponse struct {
	header    *ua.ResponseHeader
	diags     []*ua.DiagnosticInfo
	n         int // operations so far
	withDiags bool
}

// add adds the response header and the DiagnosticInfos of a response for ops
// operations. The list of a response "is empty if diagnostics information
// was not requested in the request header" (OPC 10000-4 §5.11.2.2), and a
// server may leave it empty when it has nothing to report: a response
// without DiagnosticInfos gets an empty DiagnosticInfo per operation when
// another response has some.
func (m *mergedResponse) add(h *ua.ResponseHeader, diags []*ua.DiagnosticInfo, ops int) {
	offset := int32(0)
	if m.header == nil {
		cp := ua.ResponseHeader{}
		if h != nil {
			cp = *h
		}
		cp.StringTable = append([]string(nil), cp.StringTable...)
		m.header = &cp
	} else if h != nil {
		offset = int32(len(m.header.StringTable))
		m.header.StringTable = append(m.header.StringTable, h.StringTable...)
	}
	switch {
	case len(diags) == 0 && m.withDiags:
		for range ops {
			m.diags = append(m.diags, &ua.DiagnosticInfo{})
		}
	case len(diags) > 0:
		if !m.withDiags {
			for range m.n {
				m.diags = append(m.diags, &ua.DiagnosticInfo{})
			}
			m.withDiags = true
		}
		for _, d := range diags {
			m.diags = append(m.diags, shiftDiagnosticInfo(d, offset, 0))
		}
	}
	m.n += ops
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

// readChunks is Read for a request with more operations than MaxNodesPerRead.
func (c *Client) readChunks(ctx context.Context, req *ua.ReadRequest, bounds [][2]int) (*ua.ReadResponse, error) {
	var m mergedResponse
	results := make([]*ua.DataValue, 0, len(req.NodesToRead))
	for _, b := range bounds {
		part := *req
		part.RequestHeader = chunkHeader(req.RequestHeader)
		part.NodesToRead = req.NodesToRead[b[0]:b[1]]
		res, err := c.read(ctx, &part)
		if err != nil {
			return nil, err
		}
		if err := resultCount(len(res.Results), b[1]-b[0], "nodes to read"); err != nil {
			return nil, err
		}
		results = append(results, res.Results...)
		m.add(res.ResponseHeader, res.DiagnosticInfos, b[1]-b[0])
	}
	return &ua.ReadResponse{ResponseHeader: m.header, Results: results, DiagnosticInfos: m.diags}, nil
}

// writeChunks is Write for a request with more operations than
// MaxNodesPerWrite.
func (c *Client) writeChunks(ctx context.Context, req *ua.WriteRequest, bounds [][2]int) (*ua.WriteResponse, error) {
	var m mergedResponse
	results := make([]ua.StatusCode, 0, len(req.NodesToWrite))
	for _, b := range bounds {
		part := *req
		part.RequestHeader = chunkHeader(req.RequestHeader)
		part.NodesToWrite = req.NodesToWrite[b[0]:b[1]]
		res, err := send[ua.WriteResponse](ctx, c, &part)
		if err != nil {
			return nil, err
		}
		if err := resultCount(len(res.Results), b[1]-b[0], "nodes to write"); err != nil {
			return nil, err
		}
		results = append(results, res.Results...)
		m.add(res.ResponseHeader, res.DiagnosticInfos, b[1]-b[0])
	}
	return &ua.WriteResponse{ResponseHeader: m.header, Results: results, DiagnosticInfos: m.diags}, nil
}

// browseChunks is Browse for a request with more operations than
// MaxNodesPerBrowse.
func (c *Client) browseChunks(ctx context.Context, req *ua.BrowseRequest, bounds [][2]int) (*ua.BrowseResponse, error) {
	var m mergedResponse
	results := make([]*ua.BrowseResult, 0, len(req.NodesToBrowse))
	for _, b := range bounds {
		part := *req
		part.RequestHeader = chunkHeader(req.RequestHeader)
		part.NodesToBrowse = req.NodesToBrowse[b[0]:b[1]]
		res, err := send[ua.BrowseResponse](ctx, c, &part)
		if err != nil {
			return nil, err
		}
		if err := resultCount(len(res.Results), b[1]-b[0], "nodes to browse"); err != nil {
			return nil, err
		}
		results = append(results, res.Results...)
		m.add(res.ResponseHeader, res.DiagnosticInfos, b[1]-b[0])
	}
	return &ua.BrowseResponse{ResponseHeader: m.header, Results: results, DiagnosticInfos: m.diags}, nil
}

// browseNextChunks is BrowseNext for a request with more continuation points
// than MaxNodesPerBrowse.
func (c *Client) browseNextChunks(ctx context.Context, req *ua.BrowseNextRequest, bounds [][2]int) (*ua.BrowseNextResponse, error) {
	var m mergedResponse
	results := make([]*ua.BrowseResult, 0, len(req.ContinuationPoints))
	for _, b := range bounds {
		part := *req
		part.RequestHeader = chunkHeader(req.RequestHeader)
		part.ContinuationPoints = req.ContinuationPoints[b[0]:b[1]]
		res, err := send[ua.BrowseNextResponse](ctx, c, &part)
		if err != nil {
			return nil, err
		}
		if err := resultCount(len(res.Results), b[1]-b[0], "continuation points"); err != nil {
			return nil, err
		}
		results = append(results, res.Results...)
		m.add(res.ResponseHeader, res.DiagnosticInfos, b[1]-b[0])
	}
	return &ua.BrowseNextResponse{ResponseHeader: m.header, Results: results, DiagnosticInfos: m.diags}, nil
}
