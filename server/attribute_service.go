// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// AttributeService implements the Attribute Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11
type AttributeService struct {
	srv *Server
}

// unsupportedWriteMask bits that this server does not accept on Write.
const unsupportedWriteMask = ua.DataValueStatusCode |
	ua.DataValueSourceTimestamp |
	ua.DataValueServerTimestamp |
	ua.DataValueSourcePicoseconds |
	ua.DataValueServerPicoseconds

// Read implements the OPC UA Read service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11.2
func (s *AttributeService) Read(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.ReadRequest](r)
	if err != nil {
		return nil, err
	}

	st := ua.ApplyTimestampsToReturn(&ua.DataValue{}, req.TimestampsToReturn)
	// "Negative values are invalid for maxAge" (Part 4 §5.11.2.2), and NaN is
	// no age.
	if st == ua.StatusOK && !(req.MaxAge >= 0) {
		st = ua.StatusBadMaxAgeInvalid
	}
	if st != ua.StatusOK {
		// Invalid parameters are service-level errors.
		return &ua.ReadResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, st),
			Results:        []*ua.DataValue{},
		}, nil
	}

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	results := make([]*ua.DataValue, len(req.NodesToRead))
	for i, n := range req.NodesToRead {
		s.srv.cfg.logger.Debug("read", "node_id", n.NodeID, "attribute", n.AttributeID)

		var allowed ua.StatusCode
		var pre mandated
		// The decision holds for the session, its Roles, the permissions and
		// the Node as they are when it is made. Also without a decision point
		// of the application: the application changes the address space and
		// the RoleSet without the lock of the request.
		bound := s.srv.bindDecision(sess, readPermission(n.AttributeID), n.NodeID)
		if s.srv.asksApplication() {
			pre = func() ua.StatusCode { return s.srv.readMandated(sc, n) }
		}
		s.srv.outsideAccess(ctx, func(ctx context.Context) {
			ctx = s.srv.withServiceCheck(ctx, func() ua.StatusCode { return s.srv.readStatus(sc, n) })
			allowed = s.srv.checkReadAttributeAfter(ctx, sess, n.NodeID, n.AttributeID, pre)
		})
		if allowed == ua.StatusOK {
			allowed = s.srv.stillAsked(ctx, sess)
		}
		if allowed == ua.StatusOK {
			allowed = s.srv.holdsUnlessDeleted(&bound, readPermission(n.AttributeID))
		}
		if allowed != ua.StatusOK {
			// Error DataValues must not receive fabricated timestamps.
			results[i] = &ua.DataValue{
				EncodingMask: ua.DataValueStatusCode,
				Status:       allowed,
			}
			continue
		}

		ns, err := s.srv.space(int(n.NodeID.Namespace()))
		if err != nil {
			// "The node id refers to a node that does not exist in the
			// Server address space" (Part 4 §5.11.2.4, Table 179).
			results[i] = &ua.DataValue{
				EncodingMask: ua.DataValueStatusCode,
				Status:       ua.StatusBadNodeIDUnknown,
			}
			continue
		}

		// The Node the decision was about, not another that took its NodeId.
		// A NameSpace of the application is asked without the lock of the
		// request.
		ns = inRequest(ctx, bound.boundTo(ns, 0))
		if node := ns.Node(n.NodeID); node != nil {
			if st := s.srv.checkAccessRestrictions(sc, node); st != ua.StatusOK {
				results[i] = &ua.DataValue{
					EncodingMask: ua.DataValueStatusCode,
					Status:       st,
				}
				continue
			}
		}

		dv := readAttribute(ctx, ns, n.NodeID, n.AttributeID)
		var reads bool
		s.srv.outsideFor(ctx, n.NodeID, func(context.Context) { reads = s.srv.readsSession(n.NodeID, n.AttributeID) })
		if reads {
			s.srv.outsideAccess(ctx, func(ctx context.Context) { dv = s.srv.forSession(ctx, sess, ns, n.NodeID, n.AttributeID, dv) })
		}

		// A NameSpace of the application was asked without the lock of the
		// request: the decision still holds after it.
		if s.srv.ofApplication(n.NodeID) {
			if st := s.srv.holdsUnlessDeleted(&bound, readPermission(n.AttributeID)); st != ua.StatusOK {
				results[i] = &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: st}
				continue
			}
		}

		if n.IndexRange != "" {
			dv = rangeOf(dv, n.IndexRange)
		}

		// ns.Attribute may return the DataValue stored in the node. Work on a
		// copy so that the timestamp filtering of this request neither races
		// with other readers nor alters what the node holds.
		if dv != nil {
			cp := *dv
			dv = &cp
		}
		_ = ua.ApplyTimestampsToReturn(dv, req.TimestampsToReturn)
		results[i] = dv
	}

	response := &ua.ReadResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Results:        results,
	}

	return response, nil
}

// readMandated is what the specification makes the result of the Read of rv
// over sc for every user (see mandated): a node that does not exist, the
// AccessRestrictions of the node, and the AccessLevel for the Value. The
// AccessController is asked after it.
func (s *Server) readMandated(sc *uasc.SecureChannel, rv *ua.ReadValueID) ua.StatusCode {
	n, st := s.mandatedNode(rv.NodeID)
	if n == nil {
		return st
	}
	if st := s.checkAccessRestrictions(sc, n); st != ua.StatusOK {
		return st
	}
	if rv.AttributeID != ua.AttributeIDValue {
		return ua.StatusOK
	}
	return accessLevelMandated(n, ua.AccessLevelTypeCurrentRead)
}

// writeMandated is readMandated for the Write of wv: the AccessLevel of the
// Value, and the WriteMask of another Attribute (Bad_NotWritable,
// Bad_AttributeIdInvalid).
func (s *Server) writeMandated(sc *uasc.SecureChannel, wv *ua.WriteValue) ua.StatusCode {
	n, st := s.mandatedNode(wv.NodeID)
	if n == nil {
		return st
	}
	if st := s.checkAccessRestrictions(sc, n); st != ua.StatusOK {
		return st
	}
	if wv.AttributeID != ua.AttributeIDValue {
		ns, _ := s.space(int(wv.NodeID.Namespace())) // mandatedNode found it
		return writeMaskMandated(ns, wv.NodeID, wv.AttributeID)
	}
	return accessLevelMandated(n, ua.AccessLevelTypeCurrentWrite)
}

// rangeOf returns the part of dv that an IndexRange selects.
// "Bad_IndexRangeInvalid is only used for invalid syntax of the NumericRange"
// (Part 4 §7.27): a value that could not be read keeps its status.
func rangeOf(dv *ua.DataValue, indexRange string) *ua.DataValue {
	var v *ua.Variant
	if dv != nil {
		v = dv.Value
	}
	sliced, st := ua.SliceVariantRead(v, indexRange)
	if dv != nil && isBad(dv.Status) && st != ua.StatusBadIndexRangeInvalid {
		st = dv.Status
	}
	if st != ua.StatusOK {
		return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: st}
	}
	return &ua.DataValue{
		EncodingMask:      dv.EncodingMask | ua.DataValueValue,
		Value:             sliced,
		Status:            dv.Status,
		SourceTimestamp:   dv.SourceTimestamp,
		SourcePicoseconds: dv.SourcePicoseconds,
		ServerTimestamp:   dv.ServerTimestamp,
		ServerPicoseconds: dv.ServerPicoseconds,
	}
}

// readAttribute reads an attribute for a Read request. The Value, and the
// DataType that follows from it (variableDataType), may take as long as the
// value function of the application. Everything else is read with the lock
// of the request: the values of one Read that a Write or a Method of another
// session changes together are then read all before or all after it.
func readAttribute(ctx context.Context, ns NameSpace, nid *ua.NodeID, attr ua.AttributeID) (dv *ua.DataValue) {
	if attr != ua.AttributeIDValue && attr != ua.AttributeIDDataType {
		return ns.Attribute(nid, attr)
	}
	if dv, ok := ownAttribute(ns, nid, attr); ok {
		return dv
	}
	// A value function of the application is called itself, on the
	// goroutine of the request without its lock, not through boundedValue:
	// a Read waits for it as long as the request does.
	if space, n := ownSpace(ns, nid); space != nil && n != nil {
		if val, app := n.requestValueFunc(); app {
			outside(ctx, func(context.Context) { dv = space.attributeWith(n, nid, attr, valueOf{val: val, pinned: true}) })
			return dv
		}
	}
	outside(ctx, func(context.Context) { dv = ns.Attribute(nid, attr) })
	return dv
}

// ownAttribute is ns.Attribute when it calls no code of the application. ok
// is false for a NameSpace of the application and for the Value and the
// DataType of a Variable whose value function is the application's.
func ownAttribute(ns NameSpace, id *ua.NodeID, attr ua.AttributeID) (*ua.DataValue, bool) {
	if m, ok := ns.(*MapNamespace); ok {
		return m.Attribute(id, attr), true // it has no value functions
	}
	space, n := ownSpace(ns, id)
	if space == nil {
		return nil, false
	}
	return space.ownAttributeOf(n, id, attr)
}

// ownSpace is the NodeNameSpace of the server that ns is, and the Node it has
// for id; nil for a NameSpace of the application.
func ownSpace(ns NameSpace, id *ua.NodeID) (*NodeNameSpace, *Node) {
	switch ns := ns.(type) {
	case *NodeNameSpace:
		return ns, ns.Node(id)
	case boundNamespace:
		return ns.NodeNameSpace, ns.Node(id)
	case *boundNode:
		return ns.space(), ns.Node(id)
	}
	return nil, nil
}

// HistoryRead implements the OPC UA HistoryRead service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11.3
func (s *AttributeService) HistoryRead(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.HistoryReadRequest](r)
	if err != nil {
		return nil, err
	}

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	defer s.srv.releaseOfEnded(sess)
	historian, cps := s.srv.history()

	// If ReleaseContinuationPoints is set, just release them.
	if req.ReleaseContinuationPoints && historian != nil {
		results := make([]*ua.HistoryReadResult, len(req.NodesToRead))
		for i, n := range req.NodesToRead {
			st := ua.StatusOK
			if len(n.ContinuationPoint) > 0 {
				st = cps.release(sessionKey(sess), n.ContinuationPoint)
			}
			results[i] = &ua.HistoryReadResult{StatusCode: st}
		}
		return &ua.HistoryReadResponse{
			ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
			Results:         results,
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil
	}

	if historian == nil {
		return unsupportedHistoryRead(req), nil
	}

	details := any(nil)
	if req.HistoryReadDetails != nil {
		details = req.HistoryReadDetails.Value
	}

	// The parameters of ReadEventDetails hold for every node: they are
	// checked once, and their errors are service results.
	eventDetails, eventSupported, isEvent := eventReadDetails(details)
	_, eventHistory := historian.(EventHistoryProvider)
	if isEvent && eventSupported && eventHistory {
		if st := s.checkHistoryReadEvents(req, eventDetails); st != ua.StatusOK {
			return &ua.HistoryReadResponse{
				ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, st),
				Results:         []*ua.HistoryReadResult{},
				DiagnosticInfos: []*ua.DiagnosticInfo{},
			}, nil
		}
	}

	// "If the array of Aggregates does not match the array of NodesToRead
	// then the Server shall return a StatusCode of
	// Bad_AggregateListMismatch" (Part 11 §6.5.4.2): one aggregateType per
	// node to read.
	if d := processedDetails(details); d != nil && len(d.AggregateType) != len(req.NodesToRead) {
		return &ua.HistoryReadResponse{
			ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadAggregateListMismatch),
			Results:         []*ua.HistoryReadResult{},
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil
	}

	if st := checkHistoryReadData(details, req.TimestampsToReturn); st != ua.StatusOK {
		return &ua.HistoryReadResponse{
			ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, st),
			Results:         []*ua.HistoryReadResult{},
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil
	}

	// The operations the request continues: their points are taken first, so
	// that those that begin do not free them and leave them their places.
	results := make([]*ua.HistoryReadResult, len(req.NodesToRead))
	cpReq := cps.begin(sessionKey(sess))
	points := make([]historyCP, len(req.NodesToRead))
	for i, n := range req.NodesToRead {
		var st ua.StatusCode
		if points[i], st = cpReq.resume(n.ContinuationPoint); st != ua.StatusOK {
			results[i] = &ua.HistoryReadResult{StatusCode: st}
		}
	}

	for i, n := range req.NodesToRead {
		providerCP := points[i].provider
		switch {
		case results[i] != nil:
			continue
		case len(n.ContinuationPoint) > 0:
			cpReq.settle()
		case cpReq.full():
			results[i] = &ua.HistoryReadResult{StatusCode: ua.StatusBadNoContinuationPoints}
			s.srv.limitHit(limContinuationPointRejected, "", 1)
			continue
		}

		// The HistoryProvider may take as long as its store needs.
		var result *ua.HistoryReadResult
		var bound decisionBinding
		next := 0
		outside(ctx, func(ctx context.Context) {
			if isEvent {
				result = &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
				if p, ok := historian.(EventHistoryProvider); ok && eventSupported {
					result = s.readEventHistory(ctx, sc, sess, p, historian.ReleaseContinuation, eventDetails, n.NodeID, len(req.NodesToRead), providerCP)
				}
			} else if st := s.srv.checkBoundHistory(ctx, sc, sess, n.NodeID, ua.PermissionTypeReadHistory, nil, &bound); st != ua.StatusOK {
				result = &ua.HistoryReadResult{StatusCode: st}
			} else if n.IndexRange != "" {
				// "If the Historian does not support index ranges, but an
				// indexRange parameter is provided, then the Server shall
				// return Bad_NotSupported" (Part 11 §6.4): the
				// HistoryProvider has none.
				result = &ua.HistoryReadResult{StatusCode: ua.StatusBadNotSupported}
			} else {
				var err error
				result, next, err = s.historyReadData(ctx, sc, sess, historian, req, i, details, points[i])
				if err != nil {
					result = &ua.HistoryReadResult{StatusCode: ua.StatusBadInternalError}
				}
				result = returnTimestamps(historian, result, req.TimestampsToReturn, processedDetails(details) == nil)
				// The values were read while the decision was to hold.
				if st := s.srv.holdsUnlessDeleted(&bound, ua.PermissionTypeReadHistory); st != ua.StatusOK {
					if result != nil && len(result.ContinuationPoint) > 0 {
						historian.ReleaseContinuation(result.ContinuationPoint)
					}
					result, next = &ua.HistoryReadResult{StatusCode: st}, 0
				}
			}
		})
		if result == nil {
			result = &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
		}
		if len(providerCP) > 0 && (isBad(result.StatusCode) || !continues(details)) {
			// The provider may not have seen the point, or kept it.
			historian.ReleaseContinuation(providerCP)
		}
		result.ContinuationPoint = cpReq.bind(result.ContinuationPoint, next)
		results[i] = result
	}

	return &ua.HistoryReadResponse{
		ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, nil
}

// checkHistoryReadEvents checks a HistoryRead of events as a whole: the
// number of nodes (Bad_NothingToDo, Bad_TooManyOperations against
// MaxNodesPerHistoryReadEvents) and the ReadEventDetails.
func (s *AttributeService) checkHistoryReadEvents(req *ua.HistoryReadRequest, d *ua.ReadEventDetails) ua.StatusCode {
	if len(req.NodesToRead) == 0 {
		return ua.StatusBadNothingToDo
	}
	if limit := s.srv.cfg.cap.OperationalLimits.MaxNodesPerHistoryReadEvents; limit > 0 && uint32(len(req.NodesToRead)) > limit {
		return ua.StatusBadTooManyOperations
	}
	return checkReadEventDetails(d)
}

func unsupportedHistoryRead(req *ua.HistoryReadRequest) *ua.HistoryReadResponse {
	results := make([]*ua.HistoryReadResult, len(req.NodesToRead))
	for i := range req.NodesToRead {
		results[i] = &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}
	return &ua.HistoryReadResponse{
		ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

// checkHistoryReadData checks the parameters of a HistoryRead of data that
// hold for every node: NEITHER "is not a valid setting for any HistoryRead
// accessing HistoricalDataNodes" (Part 11 §4.5), of startTime, endTime and
// numValuesPerNode "at least two of these shall be specified" (§6.5.3.2,
// §6.5.3.3), and for modified values "the returnBounds parameter shall be set
// to FALSE for this case, otherwise the Server returns a
// Bad_InvalidArgument StatusCode". The answers are service results (Part 4
// §5.11.3 Table 51).
func checkHistoryReadData(details any, ttr ua.TimestampsToReturn) ua.StatusCode {
	if _, _, isEvent := eventReadDetails(details); isEvent {
		return ua.StatusOK // "This parameter is ignored" (Part 11 §4.5)
	}
	if ttr > ua.TimestampsToReturnBoth {
		return ua.StatusBadTimestampsToReturnInvalid
	}
	d := rawModifiedDetails(details)
	switch {
	case d == nil:
		return ua.StatusOK
	case !timeDomainGiven(d.NumValuesPerNode, d.StartTime, d.EndTime):
		return ua.StatusBadHistoryOperationInvalid
	case d.IsReadModified && d.ReturnBounds:
		return ua.StatusBadInvalidArgument
	}
	return ua.StatusOK
}

// historyReadData reads the data history of operation i of req: the
// Annotations of the node for ReadAnnotationDataDetails and for the
// ReadRawModifiedDetails of its Annotations Property (Part 11 §5.1.2,
// §6.5.6), when the provider keeps them; the values of the node otherwise
// (dispatchHistoryRead). cp is the point the operation goes on from; next is
// the interval a processed read goes on with, or the time of a read at times,
// 0 for none.
func (s *AttributeService) historyReadData(ctx context.Context, sc *uasc.SecureChannel, sess *session, h HistoryProvider, req *ua.HistoryReadRequest, i int, details any, cp historyCP) (res *ua.HistoryReadResult, next int, err error) {
	nodeID, nodes := req.NodesToRead[i].NodeID, len(req.NodesToRead)
	if d := processedDetails(details); d != nil {
		// HistoryRead checked that there is an aggregateType per node.
		return readProcessed(h, d, nodeID, d.AggregateType[i], req.TimestampsToReturn, cp.interval, nodeShare(maxProcessedIntervals, maxRequestTimes, nodes))
	}
	if d := annotationReadDetails(details); d != nil {
		return readTimes(d.ReqTimes, cp.interval, nodes, func(times []time.Time) (*ua.HistoryReadResult, error) {
			return s.readAnnotations(ctx, sc, sess, h, times, nodeID)
		})
	}
	if d := atTimeDetails(details); d != nil {
		return readTimes(d.ReqTimes, cp.interval, nodes, func(times []time.Time) (*ua.HistoryReadResult, error) {
			reader, ok := h.(AtTimeHistoryReader)
			if !ok {
				return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
			}
			return reader.ReadAtTime(nodeID, times, d.UseSimpleBounds)
		})
	}
	if cp.interval > 0 {
		// The point of a processed read or of one at times.
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadContinuationPointInvalid}, 0, nil
	}
	if p, ok := h.(AnnotationHistoryProvider); ok {
		if d := rawModifiedDetails(details); d != nil {
			if owner := s.srv.annotationsPropertyOwner(nodeID); owner != nil {
				if st := s.srv.checkDataHistory(ctx, sc, sess, owner, ua.PermissionTypeReadHistory, nil); st != ua.StatusOK {
					return &ua.HistoryReadResult{StatusCode: st}, 0, nil
				}
				if d.IsReadModified {
					return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, 0, nil
				}
				res, err = p.ReadRawAnnotations(owner, d.StartTime, d.EndTime, d.NumValuesPerNode, cp.provider)
				return res, 0, err
			}
		}
	}
	res, err = s.dispatchHistoryRead(h, details, nodeID, cp.provider)
	return res, 0, err
}

// continues reports whether a HistoryRead with the details given continues at
// a continuation point: the other reads have none.
func continues(details any) bool {
	_, _, isEvent := eventReadDetails(details)
	return isEvent || rawModifiedDetails(details) != nil
}

// rawModifiedDetails returns the ReadRawModifiedDetails of a HistoryRead,
// nil for other details.
func rawModifiedDetails(details any) *ua.ReadRawModifiedDetails {
	switch v := details.(type) {
	case *ua.ReadRawModifiedDetails:
		return v
	case ua.ReadRawModifiedDetails:
		return &v
	}
	return nil
}

// dispatchHistoryRead reads the raw or modified history of nodeID.
func (s *AttributeService) dispatchHistoryRead(h HistoryProvider, details any, nodeID *ua.NodeID, continuationPoint []byte) (*ua.HistoryReadResult, error) {
	switch v := details.(type) {
	case *ua.ReadRawModifiedDetails:
		return readRawModified(h, v, nodeID, continuationPoint)
	case ua.ReadRawModifiedDetails:
		return readRawModified(h, &v, nodeID, continuationPoint)
	case *ua.ReadProcessedDetails: // nil
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationInvalid}, nil
	default:
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
	}
}

// atTimeDetails returns the ReadAtTimeDetails of a HistoryRead, nil for other
// details.
func atTimeDetails(details any) *ua.ReadAtTimeDetails {
	switch v := details.(type) {
	case *ua.ReadAtTimeDetails:
		return v
	case ua.ReadAtTimeDetails:
		return &v
	}
	return nil
}

// processedDetails returns the ReadProcessedDetails of a HistoryRead, nil
// for other details.
func processedDetails(details any) *ua.ReadProcessedDetails {
	switch v := details.(type) {
	case *ua.ReadProcessedDetails:
		return v
	case ua.ReadProcessedDetails:
		return &v
	}
	return nil
}

func readRawModified(h HistoryProvider, details *ua.ReadRawModifiedDetails, nodeID *ua.NodeID, continuationPoint []byte) (*ua.HistoryReadResult, error) {
	if details.IsReadModified {
		reader, ok := h.(ModifiedHistoryReader)
		if !ok {
			return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
		}
		return reader.ReadModified(nodeID, details.StartTime, details.EndTime, details.NumValuesPerNode, continuationPoint)
	}
	return h.ReadRaw(
		nodeID,
		details.StartTime,
		details.EndTime,
		details.NumValuesPerNode,
		details.ReturnBounds,
		continuationPoint,
	)
}

// Write implements the OPC UA Write service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11.4
func (s *AttributeService) Write(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {

	req, err := safeReq[*ua.WriteRequest](r)
	if err != nil {
		return nil, err
	}

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)

	status := make([]ua.StatusCode, len(req.NodesToWrite))
	// old holds the values the writes replace, for their audit events.
	audit := s.srv.auditsChanges()
	var old []*ua.Variant
	if audit {
		old = make([]*ua.Variant, len(req.NodesToWrite))
	}
	var jobs []valueWriteJob
	// The OperationGuards learn that the writes are over when the request
	// is: the writes of ValueWriters run after the loop, off the dispatcher
	// when the request is answered later.
	var dones []func()
	finish := func() {
		for _, done := range dones {
			done()
		}
	}
	answeredLater := false
	defer func() {
		if !answeredLater {
			finish()
		}
	}()

	// write is the operation i. A panic of application code in it (an
	// AccessController, a Guard, a NameSpace) fails that operation with
	// Bad_InternalError; the others go on (a Write is no transaction).
	write := func(i int) (st ua.StatusCode) {
		defer func() {
			if r := recover(); r != nil {
				logPanic(s.srv.cfg.logger, "writing", r, "node_id", req.NodesToWrite[i].NodeID)
				st = ua.StatusBadInternalError
			}
		}()
		n := req.NodesToWrite[i]
		s.srv.cfg.logger.Debug("write", "node_id", n.NodeID, "attribute", n.AttributeID)

		var pre mandated
		// See Read: bound also without a decision point of the application.
		bound := s.srv.bindDecision(sess, writePermission(n.AttributeID), n.NodeID)
		if s.srv.asksApplication() {
			pre = func() ua.StatusCode { return s.srv.writeMandated(sc, n) }
		}
		// The AccessController and the Guards decide without the lock of
		// the request; bound tells below whether the decision still holds.
		done := noDone
		s.srv.outsideAccess(ctx, func(ctx context.Context) {
			ctx = s.srv.withServiceCheck(ctx, func() ua.StatusCode { return s.srv.writeStatus(sc, n) })
			st, done = s.srv.checkWriteAttributeAfter(ctx, sess, n.NodeID, n.AttributeID, pre)
		})
		dones = append(dones, done)
		if st == ua.StatusOK {
			st = s.srv.stillAsked(ctx, sess)
		}
		if st == ua.StatusOK {
			st = s.srv.holdsUnlessDeleted(&bound, writePermission(n.AttributeID))
		}
		if st != ua.StatusOK {
			return st
		}

		ns, err := s.srv.space(int(n.NodeID.Namespace()))
		if err != nil {
			return ua.StatusBadNodeIDUnknown // Part 4 §5.11.4.4
		}
		// The write goes to the Node the decision was about, not to another
		// that took its NodeId. A NameSpace of the application is asked
		// without the lock of the request.
		ns = inRequest(ctx, bound.boundTo(ns, 0))
		node := ns.Node(n.NodeID)
		// A Value a ValueWriter takes is written by the writer after the loop.
		var writer ValueWriter
		if node != nil && n.AttributeID == ua.AttributeIDValue && sess != nil {
			writer = node.ValueWriter()
		}

		// Whether the Value may be written at all comes before what the
		// DataValue carries: a Variable whose AccessLevel has no CurrentWrite
		// is Bad_NotWritable, and one whose UserAccessLevel has none is
		// Bad_UserAccessDenied (Part 3 §5.6.2, Part 4 §5.11.4), whatever
		// StatusCode or timestamps the client sent with the value. A Value a
		// ValueWriter takes is checked the same way.
		if node != nil {
			if st := s.srv.checkAccessRestrictions(sc, node); st != ua.StatusOK {
				return st
			}
			if n.AttributeID == ua.AttributeIDValue {
				if st := node.AccessStatus(ua.AccessLevelTypeCurrentWrite); st != ua.StatusOK {
					return st
				}
			}
		}
		if isEnabledFlag(n) {
			return s.srv.diag.writeEnabledFlag(n)
		}
		deferWrite := func(dv *ua.DataValue) {
			jobs = append(jobs, valueWriteJob{index: i, writer: writer, node: s.srv.writtenNode(&bound, n.NodeID, node), write: &ValueWrite{Session: sess.handle(), NodeID: n.NodeID, Value: dv}})
		}
		// The server stores no StatusCode or timestamps a client writes
		// (Part 4 §5.11.4: Bad_WriteNotSupported); a writer gets them and
		// decides.
		if writer == nil && n.Value != nil && n.Value.EncodingMask&unsupportedWriteMask != 0 {
			return ua.StatusBadWriteNotSupported
		}

		// The Value before is that of the write, from the read to the write
		// of it (lockValue): what changes, the merge of a range, the audit
		// and a DataType that follows from the Value. A value function of
		// the application is called without the locks, and the decision is
		// checked again after the wait. A Value a ValueWriter takes needs
		// it only for a range, the audit or the DataType.
		var before valueOf
		if node != nil && n.AttributeID == ua.AttributeIDValue {
			read := writer == nil || n.IndexRange != "" || audit || node.dataTypeOfValue()
			var relocked bool
			var st ua.StatusCode
			before, relocked, st = lockValue(ctx, ns, n.NodeID, node, read)
			if st != ua.StatusOK {
				return st
			}
			defer node.valueMu.end()
			if relocked {
				st := s.srv.stillAsked(ctx, sess)
				if st == ua.StatusOK {
					st = s.srv.holdsUnlessDeleted(&bound, writePermission(n.AttributeID))
				}
				if st != ua.StatusOK {
					return st
				}
			}
		}
		remember := func() {
			if audit {
				if node != nil && n.AttributeID == ua.AttributeIDValue {
					old[i] = writeOldValue(valueBefore(ns, n.NodeID, before), n)
				} else {
					old[i] = writeOldValue(ns.Attribute(n.NodeID, n.AttributeID), n)
				}
			}
		}
		if node != nil && n.AttributeID == ua.AttributeIDValue && n.Value != nil {
			v, ok := s.srv.writableValue(node, n.Value.Value, before)
			if !ok {
				return ua.StatusBadTypeMismatch
			}
			n = writeOf(n, v)
		}

		if n.IndexRange != "" {
			var v *ua.Variant
			if n.Value != nil {
				v = n.Value.Value
			}
			// The current value is read to merge v into it, which may run
			// application code: the decision still holds after it.
			still := func() ua.StatusCode {
				remember()
				st := s.srv.holdsUnlessDeleted(&bound, writePermission(n.AttributeID))
				if st != ua.StatusOK && audit {
					old[i] = nil // nothing was written
				}
				return st
			}
			merged, st := writeValueRange(ns, n.NodeID, n.AttributeID, n.IndexRange, v, before, still, writer == nil)
			if writer != nil && st == ua.StatusOK {
				deferWrite(&ua.DataValue{EncodingMask: ua.DataValueValue, Value: merged})
				return ua.StatusOK
			}
			return st
		}

		if n.AttributeID != ua.AttributeIDValue {
			if st := checkAttributeWrite(ns, n.NodeID, n.AttributeID, n.Value); st != ua.StatusOK {
				return st
			}
		}

		remember()
		// A NameSpace of the application was asked without the lock of the
		// request: the decision still holds after it.
		if s.srv.ofApplication(n.NodeID) {
			st := s.srv.stillAsked(ctx, sess)
			if st == ua.StatusOK {
				st = s.srv.holdsUnlessDeleted(&bound, writePermission(n.AttributeID))
			}
			if st != ua.StatusOK {
				if audit {
					old[i] = nil // nothing was written
				}
				return st
			}
		}
		if writer != nil {
			if n.Value == nil {
				return ua.StatusBadTypeMismatch
			}
			deferWrite(n.Value)
			return ua.StatusOK
		}
		val := n.Value
		if n.AttributeID == ua.AttributeIDValue && val != nil {
			val = stampWritten(val, time.Now())
		}
		if n.AttributeID == ua.AttributeIDValue {
			return setValue(ns, n.NodeID, val, before)
		}
		return ns.SetAttribute(n.NodeID, n.AttributeID, val)
	}
	// Application code that ends the goroutine (runtime.Goexit) ends the
	// Write at the operation it was called for: the operations before it
	// keep their results and are audited, that one and the rest are
	// Bad_InternalError, as are the deferred writes no ValueWriter ran.
	ran := 0
	defer func() {
		if ran == len(req.NodesToWrite) {
			return
		}
		for i := ran; i < len(status); i++ {
			status[i] = ua.StatusBadInternalError
		}
		for _, j := range jobs {
			status[j.index] = ua.StatusBadInternalError
		}
		s.srv.auditWrite(sess, req, old, status)
		answerOnExit(ctx, writeResponse(req, status))
	}()
	for i := range req.NodesToWrite {
		status[i] = write(i)
		ran++
	}
	if len(jobs) > 0 {
		if reply := answerLater(ctx); reply != nil {
			for i := range jobs {
				j := jobs[i]
				jobs[i].check = func(ctx context.Context) (ua.StatusCode, func()) { return s.srv.mayStillWrite(ctx, sc, sess, j) }
			}
			answeredLater = true
			s.srv.runValueWriters(ctx, sess, req.RequestHeader, jobs, status, func(results []ua.StatusCode) {
				// The answer goes out also when an OperationGuard ends the
				// goroutine (runtime.Goexit) in finish.
				defer reply(req, writeResponse(req, results))
				s.srv.auditWrite(sess, req, old, results)
				finish()
			})
			return nil, nil
		}
		// Called outside the dispatcher: the writers run now.
		for _, j := range jobs {
			status[j.index] = s.srv.callValueWriter(ctx, j)
		}
	}
	s.srv.auditWrite(sess, req, old, status)
	return writeResponse(req, status), nil
}

// writeResponse is the response to a Write request with its results.
func writeResponse(req *ua.WriteRequest, status []ua.StatusCode) *ua.WriteResponse {
	return &ua.WriteResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         status,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

// attributeWriteBits is the AttributeWriteMask bit (Part 3 §8.60) that makes
// each non-Value Attribute writable. Value is governed by AccessLevel and
// UserAccessLevel (Part 3 §5.6.2) and is not in the table. UserRolePermissions
// has no bit: it is derived per Session (Part 3 §5.2.10) and never written.
var attributeWriteBits = map[ua.AttributeID]ua.AttributeWriteMask{
	ua.AttributeIDNodeID:                  ua.AttributeWriteMaskNodeID,
	ua.AttributeIDNodeClass:               ua.AttributeWriteMaskNodeClass,
	ua.AttributeIDBrowseName:              ua.AttributeWriteMaskBrowseName,
	ua.AttributeIDDisplayName:             ua.AttributeWriteMaskDisplayName,
	ua.AttributeIDDescription:             ua.AttributeWriteMaskDescription,
	ua.AttributeIDWriteMask:               ua.AttributeWriteMaskWriteMask,
	ua.AttributeIDUserWriteMask:           ua.AttributeWriteMaskUserWriteMask,
	ua.AttributeIDIsAbstract:              ua.AttributeWriteMaskIsAbstract,
	ua.AttributeIDSymmetric:               ua.AttributeWriteMaskSymmetric,
	ua.AttributeIDInverseName:             ua.AttributeWriteMaskInverseName,
	ua.AttributeIDContainsNoLoops:         ua.AttributeWriteMaskContainsNoLoops,
	ua.AttributeIDEventNotifier:           ua.AttributeWriteMaskEventNotifier,
	ua.AttributeIDDataType:                ua.AttributeWriteMaskDataType,
	ua.AttributeIDValueRank:               ua.AttributeWriteMaskValueRank,
	ua.AttributeIDArrayDimensions:         ua.AttributeWriteMaskArrayDimensions,
	ua.AttributeIDAccessLevel:             ua.AttributeWriteMaskAccessLevel,
	ua.AttributeIDUserAccessLevel:         ua.AttributeWriteMaskUserAccessLevel,
	ua.AttributeIDMinimumSamplingInterval: ua.AttributeWriteMaskMinimumSamplingInterval,
	ua.AttributeIDHistorizing:             ua.AttributeWriteMaskHistorizing,
	ua.AttributeIDExecutable:              ua.AttributeWriteMaskExecutable,
	ua.AttributeIDUserExecutable:          ua.AttributeWriteMaskUserExecutable,
	ua.AttributeIDDataTypeDefinition:      ua.AttributeWriteMaskDataTypeDefinition,
	ua.AttributeIDRolePermissions:         ua.AttributeWriteMaskRolePermissions,
	ua.AttributeIDAccessRestrictions:      ua.AttributeWriteMaskAccessRestrictions,
	ua.AttributeIDAccessLevelEx:           ua.AttributeWriteMaskAccessLevelEx,
}

// checkAttributeWrite decides a Write of a non-Value Attribute (Part 4
// §5.11.4) before the namespace stores it:
//
//   - NodeId and NodeClass: Bad_NotWritable whatever the WriteMask says. Part 3
//     §8.60 has bits for them, but this server keys its address space by
//     NodeId and derives references and Read results from the NodeClass, so
//     it cannot honour them (open62541 refuses both as well).
//   - UserRolePermissions and unknown Attribute ids: Bad_NotWritable and
//     Bad_AttributeIdInvalid.
//   - The bit of the Attribute must be set in the WriteMask of the Node
//     (Part 3 §5.2.7), else Bad_NotWritable. A Node without a WriteMask
//     Attribute, which includes every Node built with the Go API unless it
//     sets one, has nothing writable.
//   - If the Node carries a UserWriteMask Attribute (Part 3 §5.2.8) the bit
//     must be set there too, else Bad_UserAccessDenied, as UserAccessLevel is
//     for the Value (Node.accessStatus). Per-user decisions beyond that stay
//     with the AccessController, which is asked first.
//   - The value must be a scalar or array of the DataType Part 3 defines for
//     the Attribute (Part 3 §5.2 to §5.8, summarised in §5.9), else
//     Bad_TypeMismatch (Part 4 §5.11.4).
//   - The reserved bits of an EventNotifier "Shall always be zero" (Part 3
//     §8.59), else Bad_OutOfRange.
//
// Server-internal code that sets attributes through Node.SetAttribute or
// NameSpace.SetAttribute is not subject to these checks.
func checkAttributeWrite(ns NameSpace, id *ua.NodeID, attr ua.AttributeID, dv *ua.DataValue) ua.StatusCode {
	if st := writeMaskMandated(ns, id, attr); st != ua.StatusOK {
		return st
	}
	bit := attributeWriteBits[attr]
	if user, st := writeMaskOf(ns, id, ua.AttributeIDUserWriteMask); st == ua.StatusOK && user&uint32(bit) == 0 {
		return ua.StatusBadUserAccessDenied
	}
	if !attributeValueTypeOK(attr, dv) {
		return ua.StatusBadTypeMismatch
	}
	if attr == ua.AttributeIDEventNotifier && eventNotifierBits(dv)&^eventNotifierMask != 0 {
		return ua.StatusBadOutOfRange
	}
	return ua.StatusOK
}

// writeMaskMandated is the part of checkAttributeWrite for every user: the
// Attributes that are never written and the WriteMask.
func writeMaskMandated(ns NameSpace, id *ua.NodeID, attr ua.AttributeID) ua.StatusCode {
	if attr == ua.AttributeIDNodeID || attr == ua.AttributeIDNodeClass || attr == ua.AttributeIDUserRolePermissions {
		return ua.StatusBadNotWritable
	}
	bit, ok := attributeWriteBits[attr]
	if !ok {
		return ua.StatusBadAttributeIDInvalid
	}
	mask, st := writeMaskOf(ns, id, ua.AttributeIDWriteMask)
	if st == ua.StatusBadNodeIDUnknown {
		return st
	}
	if mask&uint32(bit) == 0 {
		return ua.StatusBadNotWritable
	}
	return ua.StatusOK
}

// writeMaskOf reads the WriteMask or UserWriteMask of a Node: from the Node
// itself when the namespace holds Nodes (so that the AccessLevel check of
// NodeNameSpace.Attribute, which is about the Value, does not hide it), from
// the namespace otherwise. A missing Attribute or one that is not a UInt32
// is reported as Bad_AttributeIdInvalid with a zero mask.
func writeMaskOf(ns NameSpace, id *ua.NodeID, attr ua.AttributeID) (uint32, ua.StatusCode) {
	var dv *ua.DataValue
	if n := ns.Node(id); n != nil {
		a, err := n.Attribute(attr)
		if err != nil || a == nil {
			return 0, ua.StatusBadAttributeIDInvalid
		}
		dv = a.Value
	} else {
		dv = ns.Attribute(id, attr)
		if dv != nil && dv.Status == ua.StatusBadNodeIDUnknown {
			return 0, ua.StatusBadNodeIDUnknown
		}
	}
	if dv == nil || dv.Value == nil || dv.Status != ua.StatusOK {
		return 0, ua.StatusBadAttributeIDInvalid
	}
	m, ok := dv.Value.Value().(uint32)
	if !ok {
		return 0, ua.StatusBadAttributeIDInvalid
	}
	return m, ua.StatusOK
}

// attributeValueTypeOK reports whether dv holds a value of the DataType of a
// non-Value Attribute (Part 3 §5.2 to §5.8, summarised in §5.9). A missing
// value is a mismatch: these Attributes have no null value to write.
func attributeValueTypeOK(attr ua.AttributeID, dv *ua.DataValue) bool {
	if dv == nil || dv.Value == nil {
		return false
	}
	switch v := dv.Value.Value().(type) {
	case *ua.QualifiedName:
		return v != nil && attr == ua.AttributeIDBrowseName
	case *ua.LocalizedText:
		return v != nil && (attr == ua.AttributeIDDisplayName || attr == ua.AttributeIDDescription ||
			attr == ua.AttributeIDInverseName)
	case uint32:
		// WriteMask and UserWriteMask are AttributeWriteMask, AccessLevelEx
		// is AccessLevelExType: OptionSets of UInt32 (Part 3 §8.60, §8.58).
		return attr == ua.AttributeIDWriteMask || attr == ua.AttributeIDUserWriteMask ||
			attr == ua.AttributeIDAccessLevelEx
	case bool:
		return attr == ua.AttributeIDIsAbstract || attr == ua.AttributeIDSymmetric ||
			attr == ua.AttributeIDContainsNoLoops || attr == ua.AttributeIDHistorizing ||
			attr == ua.AttributeIDExecutable || attr == ua.AttributeIDUserExecutable
	case byte:
		// EventNotifier is EventNotifierType, AccessLevel and UserAccessLevel
		// are AccessLevelType: OptionSets of Byte (Part 3 §8.59, §8.57).
		return attr == ua.AttributeIDEventNotifier || attr == ua.AttributeIDAccessLevel ||
			attr == ua.AttributeIDUserAccessLevel
	case uint16:
		// AccessRestrictionType is an OptionSet of UInt16 (Part 3 §8.56).
		return attr == ua.AttributeIDAccessRestrictions
	case *ua.NodeID:
		return v != nil && attr == ua.AttributeIDDataType
	case int32:
		return attr == ua.AttributeIDValueRank
	case []uint32:
		return attr == ua.AttributeIDArrayDimensions
	case float64:
		// Duration is a subtype of Double (Part 3 §8.13).
		return attr == ua.AttributeIDMinimumSamplingInterval
	case *ua.ExtensionObject:
		if v == nil || attr != ua.AttributeIDDataTypeDefinition {
			return false
		}
		switch v.Value.(type) {
		case *ua.StructureDefinition, *ua.EnumDefinition:
			return true
		}
		return false
	case []*ua.ExtensionObject:
		if attr != ua.AttributeIDRolePermissions {
			return false
		}
		for _, eo := range v {
			if eo == nil {
				return false
			}
			if _, ok := eo.Value.(*ua.RolePermissionType); !ok {
				return false
			}
		}
		return true
	}
	return false
}

// stampWritten returns a copy of a DataValue a client wrote to a Value
// Attribute with the time the server received it as its SourceTimestamp.
// The SourceTimestamp "should indicate the time of the last change of the
// value" (Part 4 §7.11.3): the write is that change, and the server applies
// the timestamp because the client cannot (Write answers
// Bad_WriteNotSupported for timestamps, §5.11.4.2). UA-.NETStandard
// (BaseVariableState) also stamps the SourceTimestamp of a write with the
// time of the write. The ServerTimestamp, the time the server "knew it to be
// accurate" (§7.11.4), is left to the Read, the sampling of a monitored item
// and the PubSub publisher, which stamp the time they take the value.
func stampWritten(dv *ua.DataValue, now time.Time) *ua.DataValue {
	cp := *dv
	cp.SourceTimestamp = now.UTC()
	cp.SourcePicoseconds = 0
	cp.EncodingMask = cp.EncodingMask&^ua.DataValueSourcePicoseconds | ua.DataValueSourceTimestamp
	return &cp
}

// HistoryUpdate implements the OPC UA HistoryUpdate service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.11.5
func (s *AttributeService) HistoryUpdate(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.HistoryUpdateRequest](r)
	if err != nil {
		return nil, err
	}

	// MaxNodesPerHistoryUpdateEvents bounds the event details of a request.
	if limit := s.srv.cfg.cap.OperationalLimits.MaxNodesPerHistoryUpdateEvents; limit > 0 {
		var events uint32
		for _, d := range req.HistoryUpdateDetails {
			if d != nil && isEventUpdateDetails(d.Value) {
				events++
			}
		}
		if events > limit {
			return &ua.HistoryUpdateResponse{
				ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadTooManyOperations),
				Results:         []*ua.HistoryUpdateResult{},
				DiagnosticInfos: []*ua.DiagnosticInfo{},
			}, nil
		}
	}

	sess := s.srv.sb.lookup(req.RequestHeader.AuthenticationToken, sc, reqID)
	historian, _ := s.srv.history()
	results := make([]*ua.HistoryUpdateResult, len(req.HistoryUpdateDetails))
	diags := newDiagBuilder(nil)
	// Application code that ends the goroutine (runtime.Goexit) ends the
	// request at the update it was called for: the updates before it keep
	// their results and audit events, that one is audited and it and the
	// rest are Bad_InternalError.
	ran := 0
	defer func() {
		if ran == len(results) {
			return
		}
		failed := &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInternalError}
		if s.srv.auditsChanges() {
			s.srv.auditHistoryUpdate(sess, req.RequestHeader, historyDetails(req.HistoryUpdateDetails[ran]), failed, historyUpdateAudit{})
		}
		for i := ran; i < len(results); i++ {
			results[i] = &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInternalError}
		}
		answerOnExit(ctx, historyUpdateResponse(req, results, diags))
	}()
	for i, detailEO := range req.HistoryUpdateDetails {
		var a historyUpdateAudit
		// The HistoryProvider may take as long as its store needs.
		outside(ctx, func(ctx context.Context) {
			results[i] = s.historyUpdateOne(ctx, sc, sess, historian, detailEO, &a)
		})
		if s.srv.auditsChanges() {
			s.srv.auditHistoryUpdate(sess, req.RequestHeader, historyDetails(detailEO), results[i], a)
		}
		results[i] = fieldDiagnostics(diags, req.RequestHeader.ReturnDiagnostics, results[i], a)
		ran++
	}
	return historyUpdateResponse(req, results, diags), nil
}

// historyUpdateOne is dispatchHistoryUpdate for one update of a request. A
// panic of application code (an AccessController, a Guard, a
// HistoryProvider) fails that update with Bad_InternalError; the others go
// on.
func (s *AttributeService) historyUpdateOne(ctx context.Context, sc *uasc.SecureChannel, sess *session, historian HistoryProvider, detail *ua.ExtensionObject, a *historyUpdateAudit) (res *ua.HistoryUpdateResult) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.srv.cfg.logger, "updating history", r)
			res = &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInternalError}
		}
	}()
	return s.dispatchHistoryUpdate(ctx, sc, sess, historian, detail, a)
}

// historyUpdateResponse is the response to a HistoryUpdate request with its
// results.
func historyUpdateResponse(req *ua.HistoryUpdateRequest, results []*ua.HistoryUpdateResult, diags *diagBuilder) *ua.HistoryUpdateResponse {
	hdr := responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK)
	if len(diags.table) > 0 {
		hdr.StringTable = diags.table
	}
	return &ua.HistoryUpdateResponse{
		ResponseHeader:  hdr,
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

// isEventUpdateDetails reports whether HistoryUpdate details change event
// history.
func isEventUpdateDetails(v any) bool {
	switch v.(type) {
	case *ua.UpdateEventDetails, ua.UpdateEventDetails, *ua.DeleteEventDetails, ua.DeleteEventDetails:
		return true
	}
	return false
}

// dispatchHistoryUpdate serves one HistoryUpdateDetails. When the server
// audits it, a holds what the audit event needs that the result does not
// tell: the values the update replaces or deletes, read before it.
func (s *AttributeService) dispatchHistoryUpdate(ctx context.Context, sc *uasc.SecureChannel, sess *session, h HistoryProvider, detailEO *ua.ExtensionObject, a *historyUpdateAudit) *ua.HistoryUpdateResult {
	unsupported := &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	if detailEO == nil || detailEO.Value == nil || h == nil {
		return unsupported
	}
	// The OperationGuards learn that the update is over when it is.
	over := &operationsOver{}
	defer over.done()
	var bound decisionBinding
	var required ua.PermissionType
	if nodeID, perm, ok := historyUpdateNodeID(detailEO.Value); ok {
		required = perm
		if st := s.srv.checkBoundHistory(ctx, sc, sess, nodeID, required, over, &bound); st != ua.StatusOK {
			return &ua.HistoryUpdateResult{StatusCode: st}
		}
	}
	// still is checked where the update is handed to the HistoryProvider,
	// after the values for the audit were read: the decision still holds.
	still := func() *ua.HistoryUpdateResult {
		if st := s.srv.holdsUnlessDeleted(&bound, required); st != ua.StatusOK {
			return &ua.HistoryUpdateResult{StatusCode: st}
		}
		return nil
	}
	h = historyForUser(h, historyUser(sess))
	audit := s.srv.auditsChanges()
	switch v := historyDetails(detailEO).(type) {
	case *ua.UpdateDataDetails:
		updater, ok := h.(HistoryDataUpdater)
		if !ok {
			return unsupported
		}
		// "The Delete enumerated value is not allowed and will result in a
		// Bad_InvalidArgument error" (Part 11 §6.9.2.1), as an unknown one.
		switch v.PerformInsertReplace {
		case ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeReplace, ua.PerformUpdateTypeUpdate:
		default:
			return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInvalidArgument}
		}
		if audit && v.PerformInsertReplace != ua.PerformUpdateTypeInsert {
			a.oldValues = oldRawValues(h, v.NodeID, valueTimes(v.UpdateValues))
		}
		if res := still(); res != nil {
			return res
		}
		return updater.UpdateData(v.NodeID, v.PerformInsertReplace, v.UpdateValues)
	case *ua.UpdateStructureDataDetails:
		var res *ua.HistoryUpdateResult
		res, a.newValues, a.oldValues = s.updateAnnotations(ctx, sc, sess, h, v, over)
		return res
	case *ua.DeleteRawModifiedDetails:
		deleter, ok := h.(RawHistoryDeleter)
		if !ok {
			return unsupported
		}
		if st := checkDeleteRawRange(v.StartTime, v.EndTime); st != ua.StatusOK {
			return &ua.HistoryUpdateResult{StatusCode: st}
		}
		if audit {
			a.oldValues = oldRange(h, v)
		}
		if res := still(); res != nil {
			return res
		}
		return deleter.DeleteRawModified(v.NodeID, v.IsDeleteModified, v.StartTime, v.EndTime)
	case *ua.DeleteAtTimeDetails:
		deleter, ok := h.(AtTimeHistoryDeleter)
		if !ok {
			return unsupported
		}
		if audit {
			a.oldValues = s.srv.oldAtTimes(h, v.NodeID, v.ReqTimes)
		}
		if res := still(); res != nil {
			return res
		}
		return deleter.DeleteAtTime(v.NodeID, v.ReqTimes)
	case *ua.UpdateEventDetails:
		return s.updateEventHistory(ctx, sc, sess, h, v, a, over)
	case *ua.DeleteEventDetails:
		return s.deleteEventHistory(ctx, sc, sess, h, v, over)
	default:
		return unsupported
	}
}
