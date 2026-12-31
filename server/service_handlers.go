// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	mrand "math/rand"
	"reflect"
	"runtime/debug"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// Handler processes a service request. ctx is derived from the request and can be used
// for cancellation and timeouts; handlers should use it for downstream calls where applicable.
type Handler func(ctx context.Context, sc *uasc.SecureChannel, req ua.Request, reqID uint32) (ua.Response, error)

// initHandlers makes the services and registers their handlers, once: a server that
// is started again keeps them.
func (s *Server) initHandlers() {
	if s.view != nil {
		return
	}
	// s.registerHandlerFunc(id.ServiceFaultEncodingDefaultBinary, handleServiceFault)

	discovery := &DiscoveryService{s}
	s.builtin(id.FindServersRequestEncodingDefaultBinary, discovery.FindServers)
	s.builtin(id.FindServersOnNetworkRequestEncodingDefaultBinary, discovery.FindServersOnNetwork)
	s.builtin(id.GetEndpointsRequestEncodingDefaultBinary, discovery.GetEndpoints)
	s.builtin(id.RegisterServerRequestEncodingDefaultBinary, discovery.RegisterServer)
	s.builtin(id.RegisterServer2RequestEncodingDefaultBinary, discovery.RegisterServer2)

	// SecureChannel service (handled in the uasc stack)
	// s.registerHandlerFunc(id.OpenSecureChannelRequestEncodingDefaultBinary, handleOpenSecureChannel)
	// s.registerHandlerFunc(id.CloseSecureChannelRequestEncodingDefaultBinary, handleCloseSecureChannel)

	session := &SessionService{s}
	s.builtin(id.CreateSessionRequestEncodingDefaultBinary, session.CreateSession)
	s.builtin(id.ActivateSessionRequestEncodingDefaultBinary, session.ActivateSession)
	s.builtin(id.CloseSessionRequestEncodingDefaultBinary, session.CloseSession)
	s.builtin(id.CancelRequestEncodingDefaultBinary, session.Cancel)

	node := &NodeManagementService{s}
	s.builtin(id.AddNodesRequestEncodingDefaultBinary, node.AddNodes)
	s.builtin(id.AddReferencesRequestEncodingDefaultBinary, node.AddReferences)
	s.builtin(id.DeleteNodesRequestEncodingDefaultBinary, node.DeleteNodes)
	s.builtin(id.DeleteReferencesRequestEncodingDefaultBinary, node.DeleteReferences)

	view := &ViewService{srv: s, cps: newCPStore[browseContinuation]()}
	view.cps.evicted = s.cpEvicted
	s.view = view
	s.builtin(id.BrowseRequestEncodingDefaultBinary, view.Browse)
	s.builtin(id.BrowseNextRequestEncodingDefaultBinary, view.BrowseNext)
	s.builtin(id.TranslateBrowsePathsToNodeIDsRequestEncodingDefaultBinary, view.TranslateBrowsePathsToNodeIDs)
	s.builtin(id.RegisterNodesRequestEncodingDefaultBinary, view.RegisterNodes)
	s.builtin(id.UnregisterNodesRequestEncodingDefaultBinary, view.UnregisterNodes)

	query := &QueryService{srv: s, cps: newCPStore[queryContinuation]()}
	query.cps.evicted = s.cpEvicted
	s.query = query
	s.builtin(id.QueryFirstRequestEncodingDefaultBinary, query.QueryFirst)
	s.builtin(id.QueryNextRequestEncodingDefaultBinary, query.QueryNext)

	attr := &AttributeService{s}
	s.builtin(id.ReadRequestEncodingDefaultBinary, attr.Read)
	s.builtin(id.HistoryReadRequestEncodingDefaultBinary, attr.HistoryRead)
	s.builtin(id.WriteRequestEncodingDefaultBinary, attr.Write)
	s.builtin(id.HistoryUpdateRequestEncodingDefaultBinary, attr.HistoryUpdate)

	method := &MethodService{s}
	// CallRequest is the correct service-level handler per Part 4 §5.12.2.
	// CallMethodRequest is the per-method detail within a CallRequest, not a service message.
	s.builtin(id.CallRequestEncodingDefaultBinary, method.Call)

	sub := &SubscriptionService{
		srv:  s,
		Subs: make(map[uint32]*Subscription),
		// Start the subscription ids at a value that is unlikely to repeat
		// after a restart. A client that reconnects to a restarted server
		// asks for its old subscriptions by id (TransferSubscriptions,
		// Republish); if the new instance handed out the same small numbers
		// again, it would be given a subscription that another client has
		// just created.
		lastID: mrand.Uint32() >> 1,
	}
	s.SubscriptionService = sub
	s.builtin(id.CreateSubscriptionRequestEncodingDefaultBinary, sub.CreateSubscription)
	s.builtin(id.ModifySubscriptionRequestEncodingDefaultBinary, sub.ModifySubscription)
	s.builtin(id.SetPublishingModeRequestEncodingDefaultBinary, sub.SetPublishingMode)
	s.builtin(id.PublishRequestEncodingDefaultBinary, sub.Publish)
	s.builtin(id.RepublishRequestEncodingDefaultBinary, sub.Republish)
	s.builtin(id.TransferSubscriptionsRequestEncodingDefaultBinary, sub.TransferSubscriptions)
	s.builtin(id.DeleteSubscriptionsRequestEncodingDefaultBinary, sub.DeleteSubscriptions)

	item := &MonitoredItemService{
		SubService: sub,
		Items:      make(map[uint32]*MonitoredItem),
		Nodes:      make(map[string][]*MonitoredItem),
		Subs:       make(map[uint32][]*MonitoredItem),
	}
	s.MonitoredItemService = item
	// s.registerHandler(id.MonitoredItemCreateRequestEncodingDefaultBinary, item.MonitoredItemCreate)
	s.builtin(id.CreateMonitoredItemsRequestEncodingDefaultBinary, item.CreateMonitoredItems)
	//s.RegisterHandler(id.CreateMonitoredItemsRequestEncodingDefaultBinary, s.CreateMonitoredItems)
	// s.registerHandler(id.MonitoredItemModifyRequestEncodingDefaultBinary, item.MonitoredItemModify)
	s.builtin(id.ModifyMonitoredItemsRequestEncodingDefaultBinary, item.ModifyMonitoredItems)
	s.builtin(id.SetMonitoringModeRequestEncodingDefaultBinary, item.SetMonitoringMode)
	s.builtin(id.SetTriggeringRequestEncodingDefaultBinary, item.SetTriggering)
	s.builtin(id.DeleteMonitoredItemsRequestEncodingDefaultBinary, item.DeleteMonitoredItems)
	s.unstarted.Store(false)
}

// RegisterHandler sets h as the handler of the service whose request has the
// binary encoding NodeId typeID in namespace 0, in place of the handler of the
// server or one registered before. It is for a server that has not started:
// Start registers the server's own handlers only for the services that have
// none. After Start the server keeps its handlers for as long as it exists,
// started again included, and RegisterHandler logs a warning and changes
// nothing: the requests are served concurrently with it.
//
// h runs on the goroutine of the request without the lock of the request
// order, as the services of the server do: the requests of other sessions
// are served while it runs. The Response it returns must be one of package
// ua, which the server encodes; another fails the request with
// Bad_InternalError.
func (s *Server) RegisterHandler(typeID uint16, h Handler) {
	if !s.unstarted.Load() {
		s.cfg.logger.Warn("server: RegisterHandler after Start changes nothing: register handlers before Start", "type_id", typeID)
		return
	}
	s.handlers[typeID] = s.applicationHandler(h)
}

// applicationHandler runs h, a Handler of the application, without the lock
// of the request (outside) and accepts only a Response of package ua: the
// server reads its header later, under the lock.
func (s *Server) applicationHandler(h Handler) Handler {
	return func(ctx context.Context, sc *uasc.SecureChannel, req ua.Request, reqID uint32) (resp ua.Response, err error) {
		outside(ctx, func(ctx context.Context) { resp, err = h(ctx, sc, req, reqID) })
		if resp == nil || libraryResponse(resp) {
			return resp, err
		}
		s.cfg.logger.Error("server: a Handler returned a Response that is not one of package ua", "type", fmt.Sprintf("%T", resp))
		return nil, ua.StatusBadInternalError
	}
}

// uaPackage is the import path of package ua.
var uaPackage = reflect.TypeFor[ua.ReadResponse]().PkgPath()

// libraryResponse reports whether r is a pointer to a type of package ua,
// whose methods are the library's, and not nil. A type of the application
// that embeds one is not: its Header is the application's.
func libraryResponse(r ua.Response) bool {
	v := reflect.ValueOf(r)
	return v.Kind() == reflect.Pointer && !v.IsNil() && v.Type().Elem().PkgPath() == uaPackage
}

// builtin registers h, a handler of the server, for typeID unless the
// application registered one before Start.
func (s *Server) builtin(typeID uint16, h Handler) {
	if _, ok := s.handlers[typeID]; !ok {
		s.handlers[typeID] = h
	}
}

// serve runs the handler of a request and returns the response to send, or
// nil if the request is answered later (Publish). It never panics: a panic
// in a handler, or in application code a handler calls (method handlers,
// value functions, access controllers, validators), fails that one request
// with BadInternalError.
//
// Application code may also end the goroutine (runtime.Goexit), which
// recover does not see. serve then leaves the answer in the later of the
// request for handleRequest: the response of the handler if it returned, so
// that what an observer or the ServerMetrics do afterwards changes no
// outcome; else the one the handler gave answerOnExit, audited as the
// handler's; else a ServiceFault Bad_InternalError, audited as a panic is.
//
// The ServerMetrics are called on their lane, in order, off the request:
// OnRequest is queued before the lock of the request is taken, OnResponse
// and OnError once it is released.
func (s *Server) serve(ctx context.Context, sc *uasc.SecureChannel, reqID uint32, req ua.Request) (resp ua.Response) {
	lane := s.metricsLane()
	if lane == nil {
		return s.serveLocked(ctx, sc, reqID, req, nil)
	}
	rm := &requestMetrics{svc: serviceName(req), start: time.Now(), lane: lane}
	lane.Push(metricEvent{svc: rm.svc}, 0)
	defer s.reportMetrics(rm)
	return s.serveLocked(ctx, sc, reqID, req, rm)
}

// metricEvent is a call of the ServerMetrics, made on its lane: OnRequest
// unless done, else OnResponse or OnError.
type metricEvent struct {
	svc  string
	done bool
	d    time.Duration
	err  error
}

// metricsQueue is the number of ServerMetrics calls the server holds.
const metricsQueue = 4096

// newMetricsLane returns the lane of the ServerMetrics m, nil without.
func newMetricsLane(m ServerMetrics, logger interface{ Error(string, ...any) }) *callback.Lane[metricEvent] {
	if m == nil {
		return nil
	}
	report := func(r any) { logger.Error("recovered from a panic of the ServerMetrics", "panic", r) }
	return callback.NewLane(metricsQueue, 0, callback.Logged(report, func(ev metricEvent) {
		switch {
		case !ev.done:
			m.OnRequest(ev.svc)
		case ev.err == nil:
			m.OnResponse(ev.svc, ev.d)
		default:
			m.OnError(ev.svc, ev.d, ev.err)
		}
	}))
}

// metricsLane returns the lane of the ServerMetrics, nil without them or
// while the server is closed.
func (s *Server) metricsLane() *callback.Lane[metricEvent] {
	if s.cfg.metrics == nil {
		return nil
	}
	return s.metrics.get(func() *callback.Lane[metricEvent] { return newMetricsLane(s.cfg.metrics, s.cfg.logger) })
}

// requestMetrics is what serve tells the ServerMetrics about a request.
type requestMetrics struct {
	svc   string
	start time.Time
	lane  *callback.Lane[metricEvent]
	// done: the request was handled with err.
	done bool
	err  error
}

// report records that the request was handled with err; rm may be nil.
func (rm *requestMetrics) report(err error) {
	if rm != nil {
		rm.done, rm.err = true, err
	}
}

// reportMetrics queues OnResponse or OnError for what rm recorded.
func (s *Server) reportMetrics(rm *requestMetrics) {
	if rm.done {
		rm.lane.Push(metricEvent{svc: rm.svc, done: true, d: time.Since(rm.start), err: rm.err}, 0)
	}
}

// serveLocked is serve under the lock of the request; rm, if not nil, records
// the outcome for the ServerMetrics.
func (s *Server) serveLocked(ctx context.Context, sc *uasc.SecureChannel, reqID uint32, req ua.Request, rm *requestMetrics) (resp ua.Response) {
	s.cfg.logger.Debug("handleService", "type", fmt.Sprintf("%T", req))

	ctx, unlock := s.lockService(ctx)
	defer unlock()

	var err error
	var sess *session
	ctx, certs := s.withCertReport(ctx, req)
	// handled: the handler returned; audited: the request was audited;
	// returned: serve returns.
	handled, audited, returned := false, false, false

	defer func() {
		r := recover()
		if r == nil && returned {
			return
		}
		var exit ua.Response
		if r != nil {
			logPanic(s.cfg.logger, "handling a request", r, "type", fmt.Sprintf("%T", req), "request_id", reqID)
		} else {
			s.cfg.logger.Error("application code ended the goroutine handling a request (runtime.Goexit)",
				"type", fmt.Sprintf("%T", req), "request_id", reqID)
			switch {
			case handled && err != nil:
				exit = faultOf(req, resp, err)
			case handled:
				exit = resp
			default:
				exit = exitAnswer(ctx)
				if exit != nil {
					// What the handler did is answered and audited as done.
					s.requestDone(sc, sess, req, exit, nil, certs, rm)
					addDiagnostics(req, exit)
				}
			}
		}
		if exit == nil {
			if !audited {
				s.auditPanicked(sc, sess, req, certs)
			}
			rm.report(ua.StatusBadInternalError)
			exit = &ua.ServiceFault{ResponseHeader: responseHeader(requestHandle(req), ua.StatusBadInternalError)}
		}
		resp = exit
		s.securityResponse(ctx, SecurityResponsePrepared, statusOfResult(exit, nil))
		if r == nil {
			answerOnExit(ctx, exit)
		}
	}()

	typeID := ua.ServiceTypeID(req)
	h, ok := s.handlers[typeID]
	var status ua.StatusCode
	sess, status = s.checkSession(sc, req)
	ctx = s.withRequestObs(ctx, sc, sess, reqID, req)
	before := s.diag.beforeRequest(req)
	if ok && status != ua.StatusOK {
		// The service needs an activated session and the request has none.
		err = status
	} else if st := s.checkOperationLimits(req); ok && st != ua.StatusOK {
		err = st
	} else if ok && hasNothingToDo(req) {
		err = ua.StatusBadNothingToDo
	} else if ok {
		resp, err = h(ctx, sc, req, reqID)
	} else {
		if typeID == 0 {
			s.cfg.logger.Warn("unknown service", "type", fmt.Sprintf("%T", req))
		}
		err = ua.StatusBadServiceUnsupported
	}
	handled = true

	s.diag.afterRequest(sc, typeID, req, sess, resp, err, before)
	audited = true
	s.requestDone(sc, sess, req, resp, err, certs, rm)

	if err != nil {
		resp = faultOf(req, resp, err)
	}
	if resp != nil {
		addDiagnostics(req, resp)
		s.diag.publishResponse(resp)
	}
	s.securityResponse(ctx, SecurityResponsePrepared, statusOfResult(resp, nil))
	returned = true
	return resp
}

// exitAnswer returns the answer a handler gave answerOnExit, nil for none.
func exitAnswer(ctx context.Context) ua.Response {
	if l, _ := ctx.Value(laterKey{}).(*later); l != nil {
		return l.exit
	}
	return nil
}

// requestDone audits a request that was handled and then counts it in the
// ServerMetrics, so that what the metrics do cannot change what is audited.
// The ServerMetrics are told once the lock of the request is released.
func (s *Server) requestDone(sc *uasc.SecureChannel, sess *session, req ua.Request, resp ua.Response, err error, certs *certReport, rm *requestMetrics) {
	s.sessionServiceDone(sc, sess, req, resp, err, certs)
	s.changeServiceDone(sess, req, resp, err)
	rm.report(err)
}

// faultOf returns the ServiceFault that answers a request whose handler
// failed with err: the one the handler returned, or one with the status of
// err. The ResponseHeader carries "The requestHandle given by the Client to
// the request" (Part 4 §7.33), a ServiceFault too: the client matches the
// fault to its request by it.
func faultOf(req ua.Request, resp ua.Response, err error) ua.Response {
	if fault, ok := resp.(*ua.ServiceFault); ok {
		return fault
	}
	return &ua.ServiceFault{ResponseHeader: responseHeader(requestHandle(req), faultStatus(err))}
}

// faultStatus returns the ServiceResult for the error of a service.
func faultStatus(err error) ua.StatusCode {
	if status, ok := err.(ua.StatusCode); ok {
		return status
	}
	return ua.StatusBadUnexpectedError
}

// auditPanicked audits a request whose handler panicked, which the client is
// told as Bad_InternalError.
func (s *Server) auditPanicked(sc *uasc.SecureChannel, sess *session, req ua.Request, certs *certReport) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "auditing a request", r, "type", fmt.Sprintf("%T", req))
		}
	}()
	s.cfg.stopAt("audit of a panic", nil)
	s.sessionServiceDone(sc, sess, req, nil, ua.StatusBadInternalError, certs)
	s.changeServiceDone(sess, req, nil, ua.StatusBadInternalError)
}

// requestHandle returns the handle of a request, or 0 if it has no header.
func requestHandle(req ua.Request) uint32 {
	if req == nil {
		return 0
	}
	if hdr := req.Header(); hdr != nil {
		return hdr.RequestHandle
	}
	return 0
}

// channelWriter returns the writer of a channel registered with the server.
func (s *Server) channelWriter(sc *uasc.SecureChannel) *channelWriter {
	if s.cb == nil || sc == nil {
		return nil
	}
	return s.cb.writer(sc)
}

// writeDirect writes a response on the calling goroutine with the response
// write timeout as deadline.
func (s *Server) writeDirect(sc *uasc.SecureChannel, reqID uint32, resp ua.Response) error {
	timeout := s.cfg.responseWriteTimeout
	if timeout <= 0 {
		timeout = defaultResponseWriteTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return sc.SendResponseWithContext(ctx, reqID, resp)
}

// sendPublishResponse sends a Publish response from a subscription. The
// request it answers was parked and holds no in-flight slot, so the response
// goes into the channel's (bounded) Publish backlog. An error means that the
// client does not get the message now; the subscription keeps it in its
// retransmission queue.
func (s *Server) sendPublishResponse(sc *uasc.SecureChannel, reqID uint32, resp ua.Response) error {
	if sc == nil {
		return errChannelGone
	}
	s.diag.publishResponse(resp)
	if w := s.channelWriter(sc); w != nil {
		return w.sendUnslotted(reqID, resp)
	}
	return s.writeDirect(sc, reqID, resp)
}

// superviseMonitor keeps the request handling goroutine alive. serve
// recovers from panics in handlers; this covers everything around it. With
// WithParallelSessions(false) the requests are handled on this goroutine:
// application code that ends it (runtime.Goexit) has the request answered
// (handleRequest), and another goroutine takes over.
func (s *Server) superviseMonitor(ctx context.Context) {
	returned := false
	defer func() {
		if !returned && ctx.Err() == nil {
			s.cfg.logger.Error("application code ended the goroutine dispatching requests (runtime.Goexit); it is started again")
			go s.superviseMonitor(ctx)
		}
	}()
	for ctx.Err() == nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					logPanic(s.cfg.logger, "dispatching requests", r)
				}
			}()
			s.monitorConnections(ctx)
		}()
	}
	returned = true
}

// logPanic logs a recovered panic with its stack at Error level.
func logPanic(l *callback.Logger, what string, r any, args ...any) {
	if l == nil {
		return
	}
	args = append([]any{"panic", fmt.Sprint(r), "stack", string(debug.Stack())}, args...)
	l.Error("recovered from panic while "+what, args...)
}

// checkSession enforces the session state machine of Part 4 §5.7: apart from
// the Discovery services and the services that establish a session, every
// service is only available within a session that has been activated.
//
// Without this check a client can use the address space without ever
// authenticating (CreateSession without ActivateSession, or no session at
// all), and a request carrying the token of a session that was closed or
// has timed out keeps being served.
//
// A session is associated with one SecureChannel, the one it was last
// activated on (Part 4 §5.7.3): a request on another channel is rejected
// with Bad_SecureChannelIdInvalid. A client moves its session to a new
// channel with ActivateSession. opc.https and opcua+uajson have one virtual
// channel per security policy, so there the association names the policy.
//
// It returns the activated session of the request, nil for the services
// that need none.
func (s *Server) checkSession(sc *uasc.SecureChannel, req ua.Request) (*session, ua.StatusCode) {
	switch req.(type) {
	case *ua.FindServersRequest, *ua.FindServersOnNetworkRequest, *ua.GetEndpointsRequest,
		*ua.RegisterServerRequest, *ua.RegisterServer2Request,
		*ua.CreateSessionRequest, *ua.ActivateSessionRequest, *ua.CloseSessionRequest:
		// CloseSession is allowed for a session that was never activated;
		// its handler validates the token.
		return nil, ua.StatusOK
	}

	hdr := req.Header()
	if hdr == nil || hdr.AuthenticationToken == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}
	sess := s.sb.alive(hdr.AuthenticationToken)
	if sess == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}
	if !sess.activated.Load() {
		return nil, ua.StatusBadSessionNotActivated
	}
	if !sess.boundTo(sc) {
		return nil, ua.StatusBadSecureChannelIDInvalid
	}
	sess.touch()
	return sess, ua.StatusOK
}

func responseHeader(reqID uint32, statusCode ua.StatusCode) *ua.ResponseHeader {
	return &ua.ResponseHeader{
		Timestamp:          time.Now(),
		RequestHandle:      reqID,
		ServiceResult:      statusCode,
		ServiceDiagnostics: &ua.DiagnosticInfo{},
		StringTable:        []string{},
		AdditionalHeader:   ua.NewExtensionObject(nil),
	}
}

func serviceUnsupported(hdr *ua.RequestHeader) ua.Response {
	return &ua.ServiceFault{
		ResponseHeader: responseHeader(hdr.RequestHandle, ua.StatusBadServiceUnsupported),
	}
}

func safeReq[T ua.Request](r ua.Request) (T, error) {
	var t T
	req, ok := r.(T)
	if !ok {
		//debug.Printf("expected %T, got %T", t, r)
		return t, ua.StatusBadRequestTypeInvalid
	}
	return req, nil
}

// func handleServiceFault(s *Server, sc *uasc.SecureChannel, r ua.Request) (ua.Response, error) {
// 	debug.Printf("Handling %T", r)

// 	req, ok := r.(*ua.ServiceFault)
// 	if !ok {
// 		debug.Printf("handleServiceFault: Expected *ua.ServiceFault, got %T", r)
// 		return nil, ua.StatusBadRequestTypeInvalid
// 	}
// 	debug.Printf("Got ServiceFault: %s", req.ResponseHeader.ServiceResult)

// 	// No response required
// 	return nil, nil
// }
