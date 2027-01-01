// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// SubscriptionService implements the Subscription Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14
type SubscriptionService struct {
	srv *Server
	// pub sub stuff
	Mu   sync.Mutex
	Subs map[uint32]*Subscription

	// lastID is the most recently assigned subscription id. Guarded by Mu.
	lastID uint32

	// closed is set while the server is shut down: a CreateSubscription
	// request that is still being handled then must not start a
	// subscription that nothing would stop. Guarded by Mu.
	closed bool

	// owners are the subscriptions of Subs and their sessions, for
	// ResourceUsage.
	owners subOwners
}

// nextSubscriptionID returns an id that is not in use. Ids are handed out
// from a monotonic counter instead of being derived from the number of live
// subscriptions: after a delete, len(Subs)+1 is the id of a subscription that
// still exists, which the new one would silently replace.
// Caller must hold s.Mu.
func (s *SubscriptionService) nextSubscriptionID() uint32 {
	for {
		s.lastID++
		if s.lastID == 0 {
			continue
		}
		if _, used := s.Subs[s.lastID]; !used {
			return s.lastID
		}
	}
}

// deleteAll stops every subscription. It is called when the server shuts
// down so that no subscription goroutine outlives it.
func (s *SubscriptionService) deleteAll() {
	s.Mu.Lock()
	s.closed = true
	ids := make([]uint32, 0, len(s.Subs))
	for id := range s.Subs {
		ids = append(ids, id)
	}
	s.Mu.Unlock()
	for _, id := range ids {
		// Not DeleteSubscription: the client learns that the server stops
		// from its connection, not that it has no subscriptions.
		s.deleteSubscription(id)
	}
}

// reopen lets subscriptions be created again. It is called when the server
// starts.
func (s *SubscriptionService) reopen() {
	s.Mu.Lock()
	s.closed = false
	s.Mu.Unlock()
}

// DeleteSubscription removes all references to a subscription and all monitored items pointed at it.
func (s *SubscriptionService) DeleteSubscription(id uint32) {
	if sub := s.deleteSubscription(id); sub != nil {
		sess, _ := sub.sessionChannel()
		s.endPublishRequests(sess)
	}
}

// deleteSubscription is DeleteSubscription that leaves the queued Publish
// requests of the session alone. It returns nil when there was no such
// subscription.
func (s *SubscriptionService) deleteSubscription(id uint32) *Subscription {
	s.Mu.Lock()
	sub := s.removeNeedsLock(id)
	s.Mu.Unlock()

	s.finishDelete(id, sub)
	return sub
}

// removeNeedsLock takes the subscription out of the table so that no further
// request can address it. The caller must hold s.Mu and call finishDelete
// after releasing it.
func (s *SubscriptionService) removeNeedsLock(id uint32) *Subscription {
	sub := s.Subs[id]
	delete(s.Subs, id)
	if sub != nil {
		s.owners.remove(sub)
	}
	return sub
}

// finishDelete stops the goroutine of a removed subscription and purges its
// monitored items.
//
// It must be called without s.Mu: the monitored item service takes its own
// lock before s.Mu (CreateMonitoredItems), so calling into it with s.Mu held
// is a lock-order inversion that deadlocks the server when a subscription is
// deleted while items are created on another one.
func (s *SubscriptionService) finishDelete(id uint32, sub *Subscription) {
	if sub != nil {
		sub.Mu.Lock()
		if sub.running {
			sub.running = false
			close(sub.shutdown)
		}
		sub.forgetSentLocked()
		sub.Mu.Unlock()
		sub.closeAuthStage()
	}

	// ask the monitored item service to purge out any items that use this subscription.
	s.srv.MonitoredItemService.DeleteSub(id)
	if sub != nil {
		sub.poolJoin(nil)
	}
}

// CreateSubscription implements the OPC UA CreateSubscription service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.2
func (s *SubscriptionService) CreateSubscription(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.CreateSubscriptionRequest](r)
	if err != nil {
		return nil, err
	}

	// A subscription belongs to a session (Part 4 §5.14.2). Without one there
	// is nobody to deliver notifications to.
	sess := s.srv.sessionOn(r.Header(), sc, reqID)
	if sess == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}

	refused := numLimits
	defer func() {
		// after s.Mu
		if refused != numLimits {
			s.srv.limitHit(refused, "", 1)
		}
	}()
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if s.closed {
		return nil, ua.StatusBadShutdown
	}
	// Bad_TooManySubscriptions: the server or the session has reached its
	// maximum number of subscriptions (Part 4 §5.14.2.3).
	if len(s.Subs) >= s.srv.cfg.subscriptionLimit() || s.subscriptionsOfLocked(sess) >= s.srv.cfg.subscriptionsPerSessionLimit() {
		refused = limSubscriptionRejected
		return nil, ua.StatusBadTooManySubscriptions
	}
	// The clients of one source have a share of them, so that they leave
	// room for others (WithMaxSubscriptionsPerSource).
	if s.ofSourceLocked(sess.source) >= s.srv.cfg.subscriptionsPerSourceLimit() {
		refused = limSubscriptionSourceRefused
		return nil, ua.StatusBadTooManySubscriptions
	}
	// The memory of the subscriptions is used up (WithMaxQueuedBytes,
	// queue_pool.go): "Not enough memory to complete the operation" (Part 4
	// §7.38.2, Table 178).
	if limit, ok := s.srv.admission(sess); !ok {
		refused = limit
		return nil, ua.StatusBadOutOfMemory
	}

	newsubid := s.nextSubscriptionID()

	s.srv.cfg.logger.Info("new subscription", "sub_id", newsubid, "remote_addr", sc.RemoteAddr())

	pi, lifetime, keepalive := reviseSubscriptionParams(
		req.RequestedPublishingInterval,
		req.RequestedLifetimeCount,
		req.RequestedMaxKeepAliveCount,
		s.srv.cfg.subscriptionLifetimeLimit(),
	)

	sub := NewSubscription()
	sub.srv = s
	sub.Session = sess
	sub.Channel = sc
	sub.ID = newsubid
	sub.RevisedPublishingInterval = pi
	sub.RevisedLifetimeCount = lifetime
	sub.RevisedMaxKeepAliveCount = keepalive
	sub.MaxNotificationsPerPublish = req.MaxNotificationsPerPublish
	sub.Priority = req.Priority
	sub.publishingEnabled = req.PublishingEnabled

	s.Subs[newsubid] = sub
	s.owners.set(sub, sess)
	sub.poolJoin(sess)
	sub.running = true
	sub.Start()

	resp := &ua.CreateSubscriptionResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		SubscriptionID:            uint32(newsubid),
		RevisedPublishingInterval: pi,
		RevisedLifetimeCount:      lifetime,
		RevisedMaxKeepAliveCount:  keepalive,
	}
	return resp, nil
}

// ModifySubscription implements the OPC UA ModifySubscription service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.3
func (s *SubscriptionService) ModifySubscription(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.ModifySubscriptionRequest](r)
	if err != nil {
		return nil, err
	}

	session := s.srv.sessionOn(req.Header(), sc, reqID)

	s.Mu.Lock()
	defer s.Mu.Unlock()

	// "The Subscription id is not known or is not valid in the context of the
	// Session" (Part 4 §5.14.3.3, Table 178).
	sub, ok := s.Subs[req.SubscriptionID]
	if !ok || !sub.ownedBy(session) {
		return &ua.ModifySubscriptionResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      req.RequestHeader.RequestHandle,
				ServiceResult:      ua.StatusBadSubscriptionIDInvalid,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
		}, nil
	}

	// A durable subscription has the lifetime limit of
	// WithDurableSubscriptions, not that of WithMaxSubscriptionLifetime.
	durable := sub.durable.Load()
	limit := s.srv.cfg.subscriptionLifetimeLimit()
	if durable {
		limit = noLifetimeLimit
	}
	pi, lifetime, keepalive := reviseSubscriptionParams(
		req.RequestedPublishingInterval,
		req.RequestedLifetimeCount,
		req.RequestedMaxKeepAliveCount,
		limit,
	)
	if durable {
		lifetime = s.srv.cfg.durable.reviseDurableLifetime(req.RequestedLifetimeCount, pi, keepalive)
	}
	// Apply revised values on the modify request so the subscription goroutine
	// stores the same numbers we return to the client.
	req.RequestedPublishingInterval = pi
	req.RequestedLifetimeCount = lifetime
	req.RequestedMaxKeepAliveCount = keepalive

	// Apply the new parameters before responding so that they are in effect
	// for whatever the client sends next, then wake the subscription
	// goroutine (which owns the ticker) to re-arm its publishing timer. A nil
	// message only re-arms; if the channel is full a wake-up is already
	// pending.
	sub.Update(req)
	sub.resetLifetime()
	select {
	case sub.ModifyChannel <- nil:
	default:
	}

	return &ua.ModifySubscriptionResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		RevisedPublishingInterval: pi,
		RevisedLifetimeCount:      lifetime,
		RevisedMaxKeepAliveCount:  keepalive,
	}, nil
}

// SetPublishingMode implements the OPC UA SetPublishingMode service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.4
func (s *SubscriptionService) SetPublishingMode(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.SetPublishingModeRequest](r)
	if err != nil {
		return nil, err
	}

	session := s.srv.sessionOn(req.Header(), sc, reqID)

	s.Mu.Lock()
	defer s.Mu.Unlock()

	results := make([]ua.StatusCode, len(req.SubscriptionIDs))
	for i, subID := range req.SubscriptionIDs {
		// Part 4 §5.14.4.4, Table 178.
		sub, ok := s.Subs[subID]
		if !ok || !sub.ownedBy(session) {
			results[i] = ua.StatusBadSubscriptionIDInvalid
			continue
		}
		sub.Mu.Lock()
		sub.publishingEnabled = req.PublishingEnabled
		sub.Mu.Unlock()
		sub.resetLifetime()
		sub.wake() // the remaining notifications may be sent now (see run)
		results[i] = ua.StatusOK
	}

	return &ua.SetPublishingModeResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, nil
}

// Publish implements the OPC UA Publish service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.5
func (s *SubscriptionService) Publish(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("raw publish request")

	req, err := safeReq[*ua.PublishRequest](r)
	if err != nil {
		s.srv.cfg.logger.Error("bad PublishRequest struct")
		return nil, err
	}

	session := s.srv.sessionOn(req.RequestHeader, sc, reqID)

	if session == nil {
		response := &ua.PublishResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      req.RequestHeader.RequestHandle,
				ServiceResult:      ua.StatusBadSessionIDInvalid,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
			SubscriptionID:           0,
			MoreNotifications:        false,
			NotificationMessage:      &ua.NotificationMessage{NotificationData: []*ua.ExtensionObject{}},
			AvailableSequenceNumbers: []uint32{}, // an empty array indicates that we don't support retransmission of messages
			Results:                  []ua.StatusCode{},
			DiagnosticInfos:          []*ua.DiagnosticInfo{},
		}

		return response, nil
	}

	// "These acknowledgements are processed when the Publish request is
	// received" (Part 4 §5.14.1.2): also those of a request that is answered
	// with a ServiceFault later (publishTimedOut, queuePublishRequest).
	ackResults := s.ackPublishAcknowledgements(session, req.SubscriptionAcknowledgements)

	// A subscription of this session ended (its lifetime expired) while no
	// Publish request was available. Tell the client now, before anything
	// else: this is how it learns that the subscription is gone. A
	// subscription queues its notification before it leaves the session, so
	// that one which is not there is seen here.
	subscribed := s.sessionHasSubscriptions(session)
	if change, ok := session.takeStatusChange(); ok {
		return statusChangeResponse(req, change, ackResults), nil
	}

	// Part 4 §5.14.5.3: a Publish request for a session without subscriptions
	// is answered right away. Queuing it instead would leave the client
	// waiting for a response that no subscription will ever produce.
	if !subscribed {
		return nil, ua.StatusBadNoSubscription
	}

	// The queued request keeps the results of its acknowledgements, not the
	// acknowledgements themselves: they are processed, and a request may
	// carry as many as its message holds.
	queued := *req
	queued.SubscriptionAcknowledgements = nil
	s.srv.queuePublishRequest(session, PubReq{Req: &queued, ID: reqID, Channel: sc, received: time.Now(), acks: &ackResults})

	// The last subscription may have left the session, and the requests queued
	// before this one may have been answered, since it was looked at above.
	s.endPublishRequests(session)

	// per opcua spec, we don't respond now.  When data is available on the subscription,
	// the Subscription will respond in the background.
	return nil, nil
}

// statusChangeResponse builds the Publish response that carries a
// StatusChangeNotification (Part 4 §7.25.4).
func statusChangeResponse(req *ua.PublishRequest, change pendingStatusChange, ackResults []ua.StatusCode) *ua.PublishResponse {
	eo := ua.NewExtensionObject(&ua.StatusChangeNotification{
		Status:         change.status,
		DiagnosticInfo: &ua.DiagnosticInfo{},
	})
	eo.UpdateMask()
	return &ua.PublishResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		SubscriptionID: change.subID,
		NotificationMessage: &ua.NotificationMessage{
			SequenceNumber:   change.seq,
			PublishTime:      time.Now(),
			NotificationData: []*ua.ExtensionObject{eo},
		},
		AvailableSequenceNumbers: []uint32{},
		Results:                  ackResults,
		DiagnosticInfos:          []*ua.DiagnosticInfo{},
	}
}

// nextSequenceNumber is the sequence number of the notification message
// after last, which a keep-alive or a StatusChangeNotification carries
// without consuming it.
func nextSequenceNumber(last uint32) uint32 {
	seq := last + 1
	if seq == 0 {
		seq = 1
	}
	return seq
}

// announce sends change to the client of sess with one of its queued Publish
// requests, or keeps it on sess for the next one. ch is the channel of a
// request that does not name its own.
func (s *Subscription) announce(sess *session, ch *uasc.SecureChannel, change pendingStatusChange) {
	if pubreq, ok := s.srv.srv.takePublishRequest(sess); ok {
		resp := statusChangeResponse(pubreq.Req, change, pubreq.ackResults())
		if err := s.srv.srv.sendPublishResponse(pubreq.replyChannel(ch), pubreq.ID, resp); err == nil {
			return
		}
	}
	sess.addStatusChange(change)
}

// sendStatusChange sends the oldest StatusChangeNotification queued on sess
// with one of its queued Publish requests; without one it stays queued for
// the next. ch is the channel of a request that does not name its own.
func (s *Subscription) sendStatusChange(sess *session, ch *uasc.SecureChannel) {
	pubreq, ok := s.srv.srv.takePublishRequest(sess)
	if !ok {
		return
	}
	change, ok := sess.takeStatusChange()
	if !ok {
		// A Publish request of its own took the notification meanwhile.
		s.srv.srv.queuePublishRequest(sess, pubreq)
		return
	}
	resp := statusChangeResponse(pubreq.Req, change, pubreq.ackResults())
	if err := s.srv.srv.sendPublishResponse(pubreq.replyChannel(ch), pubreq.ID, resp); err != nil {
		sess.addStatusChange(change)
	}
}

// announceExpiry tells the client that the subscription's lifetime has
// expired, with a StatusChangeNotification carrying BadTimeout
// (Part 4 §5.14.1.1). The lifetime expires precisely because the client sent
// no Publish request, so there is usually none to answer: the notification
// then waits on the session for the next one. Without it a client that is
// still there never learns that its subscription is gone.
func (s *Subscription) announceExpiry(sess *session) {
	if sess == nil {
		return
	}
	_, ch := s.sessionChannel()
	s.announce(sess, ch, pendingStatusChange{subID: s.ID, seq: nextSequenceNumber(s.SequenceID), status: ua.StatusBadTimeout})
}

// releasePublishRequests answers every Publish request that is queued for
// sess with a ServiceFault of the given status. A queued request is answered
// when a subscription of the session has something to send; once the session
// is closed that will never happen, and the client would wait for its own
// timeout before it publishes again.
func (s *SubscriptionService) releasePublishRequests(sess *session, status ua.StatusCode) {
	if sess == nil {
		return
	}
	for {
		select {
		case pr := <-sess.PublishRequests:
			s.srv.faultPublishRequest(pr, nil, status)
		default:
			return
		}
	}
}

// endPublishRequests answers the Publish requests queued for a session without
// subscriptions: with the StatusChangeNotifications kept for the session, then
// with Bad_NoSubscription ("If this is the last Subscription for the Session,
// then all Publish requests still queued for that Session are de-queued and
// shall be returned with Bad_NoSubscription", Part 4 §5.14.8.1). No
// subscription would ever answer them.
func (s *SubscriptionService) endPublishRequests(sess *session) {
	if sess == nil || s.sessionHasSubscriptions(sess) {
		return
	}
	for {
		pr, ok := s.srv.takePublishRequest(sess)
		if !ok {
			return
		}
		change, ok := sess.takeStatusChange()
		if !ok {
			s.srv.faultPublishRequest(pr, nil, ua.StatusBadNoSubscription)
			continue
		}
		resp := statusChangeResponse(pr.Req, change, pr.ackResults())
		if err := s.srv.sendPublishResponse(pr.replyChannel(nil), pr.ID, resp); err != nil {
			sess.addStatusChange(change)
		}
	}
}

// deleteSessionSubscriptions deletes the subscriptions of the session.
func (s *SubscriptionService) deleteSessionSubscriptions(sess *session) {
	s.Mu.Lock()
	var toDelete []uint32
	for id, sub := range s.Subs {
		if own, _ := sub.sessionChannel(); own == sess {
			toDelete = append(toDelete, id)
		}
	}
	s.Mu.Unlock()
	for _, id := range toDelete {
		// Not DeleteSubscription: the Publish requests of a session that is
		// closed are answered with Bad_SessionClosed.
		s.deleteSubscription(id)
	}
}

// sessionHasSubscriptions reports whether at least one subscription is
// currently assigned to sess.
func (s *SubscriptionService) sessionHasSubscriptions(sess *session) bool {
	s.Mu.Lock()
	subs := make([]*Subscription, 0, len(s.Subs))
	for _, sub := range s.Subs {
		subs = append(subs, sub)
	}
	s.Mu.Unlock()
	for _, sub := range subs {
		if owner, _ := sub.sessionChannel(); owner == sess {
			return true
		}
	}
	return false
}

// Republish implements the OPC UA Republish service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.6
func (s *SubscriptionService) Republish(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.RepublishRequest](r)
	if err != nil {
		return nil, err
	}

	s.Mu.Lock()
	sub, ok := s.Subs[req.SubscriptionID]
	s.Mu.Unlock()

	// Part 4 §5.14.6: a subscription of another session is
	// Bad_SubscriptionIdInvalid.
	sess := s.srv.sessionOn(req.RequestHeader, sc, reqID)
	if !ok || !sub.ownedBy(sess) {
		return &ua.RepublishResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadSubscriptionIDInvalid),
		}, nil
	}

	sub.resetLifetime()

	// A message with something the session may not receive any more is not
	// available to it.
	var msg *ua.NotificationMessage
	moves := sub.moveCount()
	s.srv.outsideAccess(ctx, func(context.Context) { msg = sub.resendable(req.RetransmitSequenceNumber) })
	if msg == nil || !sub.ownedBy(sess) || !sub.stays(sess, moves) {
		return &ua.RepublishResponse{
			ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusBadMessageNotAvailable),
		}, nil
	}

	return &ua.RepublishResponse{
		ResponseHeader:      responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		NotificationMessage: msg,
	}, nil
}

// TransferSubscriptions implements the OPC UA TransferSubscriptions service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.7
func (s *SubscriptionService) TransferSubscriptions(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.TransferSubscriptionsRequest](r)
	if err != nil {
		return nil, err
	}

	requester := s.srv.sessionOn(req.Header(), sc, reqID)
	if requester == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}

	results, left := s.transfer(req, requester, sc)

	// The session a subscription has left learns it from a
	// StatusChangeNotification with Good_SubscriptionTransferred
	// (Part 4 §5.14.7.1), sent with one of its queued Publish requests or kept
	// for its next one. It carries the subscription's next sequence number
	// without consuming it, so it cannot hide a notification of the
	// subscription in its new session. Publish requests still queued in a
	// session that has no subscription left would wait for nothing: they are
	// answered with Bad_NoSubscription (Part 4 §5.14.5.3).
	for _, t := range left {
		t.sub.sendStatusChange(t.from, t.channel)
		s.endPublishRequests(t.from)
	}
	if len(left) > 0 {
		// The session and its channel may have other access rights.
		s.srv.outsideAccess(ctx, func(context.Context) { s.srv.reevaluateItems(ofSession(requester)) })
	}

	return &ua.TransferSubscriptionsResponse{
		ResponseHeader:  responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, nil
}

// transferred is a subscription that left the session from and its channel.
type transferred struct {
	sub     *Subscription
	from    *session
	channel *uasc.SecureChannel
}

// transfer moves the subscriptions of req to the session requester on sc and
// returns the results and the subscriptions that left another session.
func (s *SubscriptionService) transfer(req *ua.TransferSubscriptionsRequest, requester *session, sc *uasc.SecureChannel) (_ []*ua.TransferResult, left []transferred) {
	hits := map[limitID]int{}
	defer func() { // after the locks
		for limit, n := range hits {
			s.srv.limitHit(limit, "", n)
		}
	}()
	items := s.srv.MonitoredItemService
	if items != nil {
		items.Mu.Lock() // taken before s.Mu, as CreateMonitoredItems does
		defer items.Mu.Unlock()
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()

	// The subscriptions the requesting session owns, which it may not hold
	// more of than WithMaxSubscriptionsPerSession allows.
	owned := s.subscriptionsOfLocked(requester)
	results := make([]*ua.TransferResult, len(req.SubscriptionIDs))
	for i, subID := range req.SubscriptionIDs {
		sub, ok := s.Subs[subID]
		if !ok {
			results[i] = &ua.TransferResult{
				StatusCode: ua.StatusBadSubscriptionIDInvalid,
			}
			continue
		}

		// A subscription can only be taken over by its owner: the user
		// of the session it belongs to (Part 4 §5.14.7.1). Subscription ids
		// are easy to guess, so without this check any client could help
		// itself to the data of another.
		owner, ownerChannel := sub.sessionChannel()
		if owner == requester {
			// "the Subscription is already owned by the Session"
			// (Table 96); its channel is the one of the session.
			sub.resetLifetime()
			results[i] = &ua.TransferResult{
				StatusCode: ua.StatusBadNothingToDo,
			}
			continue
		}
		if !sameUser(owner, requester) {
			results[i] = &ua.TransferResult{
				StatusCode: ua.StatusBadUserAccessDenied,
			}
			continue
		}
		// The per-session limit of CreateSubscription also bounds
		// what a session takes over (Bad_TooManySubscriptions, Part 4
		// §5.14.7.4).
		if owned >= s.srv.cfg.subscriptionsPerSessionLimit() {
			results[i] = &ua.TransferResult{
				StatusCode: ua.StatusBadTooManySubscriptions,
			}
			hits[limSubscriptionRejected]++
			continue
		}
		// What the subscription has counts for the source of the
		// requester from now on: its share has room for it, or the
		// subscription stays where it is.
		if owner.source != requester.source {
			if limit, st := s.takesOverLocked(items, sub, requester); st != ua.StatusOK {
				results[i] = &ua.TransferResult{StatusCode: st}
				hits[limit]++
				continue
			}
		}
		owned++
		left = append(left, transferred{sub: sub, from: owner, channel: ownerChannel})
		requester.dropStatusChanges(sub.ID)
		// Queued before the subscription leaves: a Publish request of
		// the old session that finds it without the subscription
		// finds the notification (see Publish).
		owner.addStatusChange(pendingStatusChange{subID: sub.ID, seq: nextSequenceNumber(sub.seq.Load()), status: ua.StatusGoodSubscriptionTransferred})

		// Reassign the subscription to the requesting session and channel.
		sub.Mu.Lock()
		sub.moveLocked(requester)
		sub.Channel = sc
		sub.Mu.Unlock()
		sub.resetLifetime()

		// The current value of each data item in Reporting mode, or the next
		// one queued, with the next publishing interval: before the
		// subscription publishes in its new session.
		if req.SendInitialValues && items != nil {
			items.resendLocked(sub.ID)
		}

		results[i] = &ua.TransferResult{
			StatusCode:               ua.StatusOK,
			AvailableSequenceNumbers: sub.availableSequenceNumbers(),
		}
	}
	return results, left
}

// takesOverLocked reports whether the source of to has room for sub, which is
// in a session of another source, and its monitored items: ua.StatusOK, or the
// limit it would exceed and the result. items is nil without a
// MonitoredItemService. s.Mu and items.Mu are held.
func (s *SubscriptionService) takesOverLocked(items *MonitoredItemService, sub *Subscription, to *session) (limitID, ua.StatusCode) {
	cfg := s.srv.cfg
	if s.ofSourceLocked(to.source) >= cfg.subscriptionsPerSourceLimit() {
		return limSubscriptionSourceRefused, ua.StatusBadTooManySubscriptions
	}
	if items != nil && len(items.Subs[sub.ID]) > 0 {
		n := len(items.Subs[sub.ID])
		for id, other := range s.Subs {
			if own, _ := other.sessionChannel(); own != nil && own.source == to.source {
				n += len(items.Subs[id])
			}
		}
		if n > cfg.monitoredItemsPerSourceLimit() {
			return limSubscriptionSourceRefused, ua.StatusBadTooManySubscriptions
		}
	}
	// "Not enough memory to complete the operation" (Part 4 §7.38.2, Table
	// 178).
	if s.srv.qpool.sourceUsedUp(to.source) {
		return limAdmissionSourceRefused, ua.StatusBadOutOfMemory
	}
	return 0, ua.StatusOK
}

// sameUser reports whether the session to is used by the user who owns the
// subscriptions of the session from, which is the condition for transferring
// them: "The Server shall validate that the Client of that Session is
// operating on behalf of the same non-ANONYMOUS ClientUserId. [...] If the
// Client uses an ANONYMOUS UserTokenType, the Server shall validate if the
// ApplicationUri is the same for the old and the new Session and the
// MessageSecurityMode is SIGN or SIGNANDENCRYPT" (Part 4 §5.14.7.1). Without
// security an ApplicationUri is what anybody says it is.
func sameUser(from, to *session) bool {
	if from == nil || to == nil {
		return false
	}
	a, ia := from.identity()
	b, ib := to.identity()
	if !sameIdentity(a, b, ia, ib) {
		return false
	}
	return tokenTypeOf(a) != ua.UserTokenTypeAnonymous ||
		from.provesApplication() && to.provesApplication() && from.applicationURI == to.applicationURI
}

// provesApplication reports whether the ApplicationUri of the session is
// that of the certificate its channel is secured with.
func (s *session) provesApplication() bool {
	sc := s.channel.Load()
	if sc == nil || s.applicationURI == "" {
		return false
	}
	mode := sc.SecurityMode()
	return mode == ua.MessageSecurityModeSign || mode == ua.MessageSecurityModeSignAndEncrypt
}

// DeleteSubscriptions implements the OPC UA DeleteSubscriptions service.
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.14.8
func (s *SubscriptionService) DeleteSubscriptions(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	s.srv.cfg.logger.Debug("handling request", "type", fmt.Sprintf("%T", r))

	req, err := safeReq[*ua.DeleteSubscriptionsRequest](r)
	if err != nil {
		return nil, err
	}
	session := s.srv.sessionOn(req.Header(), sc, reqID)

	// The subscriptions are taken out of the table under the lock, so a
	// second request for the same id is answered with
	// BadSubscriptionIdInvalid, and are torn down before the response is
	// sent, so the client can rely on them being gone. (Deleting them from a
	// background goroutine reported success twice for concurrent requests
	// and left the subscription alive for a moment after the response.)
	removed := make(map[uint32]*Subscription)

	s.Mu.Lock()
	results := make([]ua.StatusCode, len(req.SubscriptionIDs))
	for i := range req.SubscriptionIDs {

		subid := req.SubscriptionIDs[i]
		// Part 4 §5.14.8.4, Table 178.
		sub, ok := s.Subs[subid]
		if !ok || !sub.ownedBy(session) {
			results[i] = ua.StatusBadSubscriptionIDInvalid
			continue
		}
		removed[subid] = s.removeNeedsLock(subid)
		results[i] = ua.StatusOK
	}
	s.Mu.Unlock()

	for subid, sub := range removed {
		// The logger is application code: it is not called with s.Mu held.
		s.srv.cfg.logger.Info("subscription deleted by client", "sub_id", subid)
		s.finishDelete(subid, sub)
	}
	if len(removed) > 0 {
		s.endPublishRequests(session)
	}
	return &ua.DeleteSubscriptionsResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,                //                  []StatusCode
		DiagnosticInfos: []*ua.DiagnosticInfo{}, //          []*DiagnosticInfo
	}, nil
}

type PubReq struct {
	// The data of the publish request
	Req *ua.PublishRequest

	// The request ID (from the header) of the publish request.  This has to be used when replying.
	ID uint32

	// Channel is the secure channel the Publish request arrived on. The
	// response has to be sent on the same channel: after a client reconnect
	// the session lives on a new channel, while the channel the subscription
	// was created on is gone.
	Channel *uasc.SecureChannel

	// received is when the request arrived, from which its TimeoutHint
	// counts (publishTimedOut); the zero time for a request queued
	// without it, which never times out.
	received time.Time

	// acks are the results of its SubscriptionAcknowledgements, which were
	// processed when it was received (Part 4 §5.14.1.2). A pointer: PubReq
	// is comparable.
	acks *[]ua.StatusCode
}

// ackResults returns the results of the SubscriptionAcknowledgements, nil for
// a request that was queued without them.
func (p PubReq) ackResults() []ua.StatusCode {
	if p.acks == nil {
		return nil
	}
	return *p.acks
}

// replyChannel returns the secure channel on which the response to this
// request is sent: the one it arrived on, or fallback for requests that were
// queued without one.
func (p PubReq) replyChannel(fallback *uasc.SecureChannel) *uasc.SecureChannel {
	if p.Channel != nil {
		return p.Channel
	}
	return fallback
}

// Subscription is the type that with its run function works in the background fulfilling subscription
// publishes.
//
// NotifyChannel wakes the background task when its state changed other than by a sample: samples wait in the
// queues of the MonitoredItems, where it finds them when the publishing interval ends.
type Subscription struct {
	// authMu guards the authorization stage of the events of the
	// subscription (model_journal.go).
	authMu     sync.Mutex
	auth       *callback.Stage[stagedEvent]
	authClosed bool
	// samples is the data stage of the samples of its items that ask the
	// application (sample_stage.go), also guarded by authMu.
	samples *callback.Stage[itemSample]

	srv                        *SubscriptionService
	Session                    *session
	ID                         uint32
	RevisedPublishingInterval  float64
	RevisedLifetimeCount       uint32
	RevisedMaxKeepAliveCount   uint32
	MaxNotificationsPerPublish uint32
	Priority                   uint8
	Channel                    *uasc.SecureChannel
	SequenceID                 uint32
	// moves counts the calls of moveLocked.
	moves uint32
	// seq is SequenceID for the goroutines other than run, which alone
	// changes SequenceID (TransferSubscriptions reads it).
	seq atomic.Uint32
	// lifetimeCount is the lifetime counter of run, state its state
	// (diagnostics.go).
	lifetimeCount atomic.Uint32
	state         publishState
	//SeqNums                   map[uint32]struct{}
	T *time.Ticker

	NotifyChannel      chan *ua.MonitoredItemNotification
	EventNotifyChannel chan *ua.EventFieldList
	ModifyChannel      chan *ua.ModifySubscriptionRequest
	// serving is set while run serves the subscription: it finds the samples
	// in the queues of the items when the publishing interval ends, and is not
	// woken for each of them (notifySample).
	serving atomic.Bool

	// loose is the retransmission queue of a subscription without a session
	// (retransmission.go); deleted is set once the subscription is deleted.
	loose   retransmissionQueue
	deleted bool

	// the running flag and shutdown channel are used to signal the background task that it should stop.
	// multiple places can kill the subscription so make sure you check the running flag using the mutex
	// before closing the shutdown channel.
	Mu                sync.Mutex
	running           bool
	publishingEnabled bool
	shutdown          chan struct{}

	// evMu guards the event queues of the event items of the subscription
	// (MonitoredItem.events) and looseEvents; see event_queue.go.
	evMu        sync.Mutex
	evSeq       uint64
	looseEvents []queuedEvent
	evItems     map[*MonitoredItem]struct{} // the items with queued events
	// evWeight is what the queued events take of the budgets, evAccount the
	// counter of the session they take it from (event_budget.go).
	evWeight  int64
	evAccount *atomic.Int64
	// poolBytes is what the subscription holds of the memory budget of the
	// server (queue_pool.go).
	poolBytes atomic.Int64
	// poolSource is the source poolBytes counts for, nil for none; it changes
	// with poolMu held, which charges of poolBytes hold too.
	poolSource atomic.Pointer[poolSource]
	poolMu     sync.Mutex
	// triggerLinks is the number of the triggering links of the items of the
	// subscription (SetTriggering), which
	// WithMaxTriggeringLinksPerSubscription bounds. Guarded by
	// MonitoredItemService.Mu.
	triggerLinks int

	// durable is set by SetSubscriptionDurable (subscription_durable.go):
	// the subscription has the lifetime and queue sizes of a durable
	// subscription.
	durable atomic.Bool
}

// Subscription parameter revision policy (Part 4 §5.14.2.2). Peers may choose
// different numbers; this stack enforces a stable, documented clamp, the
// maximum lifetime of WithMaxSubscriptionLifetime and the
// LifetimeCount ≥ 3 × MaxKeepAliveCount constraint.
const (
	minPublishingIntervalMS = 10.0
	maxPublishingIntervalMS = 3_600_000.0 // 1 hour
	minKeepAliveCount       = uint32(1)
	maxKeepAliveCount       = uint32(10_000)
	minLifetimeCount        = uint32(3)
	maxLifetimeCount        = uint32(100_000)
)

// noLifetimeLimit is the maxLifetimeMS of reviseSubscriptionParams for a
// durable subscription, whose lifetime has its own limit
// (reviseDurableLifetime).
var noLifetimeLimit = math.Inf(1)

// reviseSubscriptionParams clamps publishing interval / keepalive / lifetime,
// keeps the lifetime, publishing interval × lifetime count, within
// maxLifetimeMS (WithMaxSubscriptionLifetime) and enforces
// RevisedLifetimeCount >= 3 × RevisedMaxKeepAliveCount ("The lifetime of the
// Subscription shall be a minimum of three times the keep-alive interval
// negotiated by the Server", Part 4 §5.14.2.2).
//
// The server "may negotiate this value up or down to meet its own
// constraints" for the publishing interval and the keep-alive count (Part 4
// §5.14.2.2, §5.14.3.2): when the lifetime count that fits is too small for
// three keep-alive counts, the keep-alive count is lowered; when not even
// the smallest counts fit (a publishing interval above a third of the
// maximum lifetime), the publishing interval is lowered to that third.
// maxLifetimeMS is at least 3 × minPublishingIntervalMS
// (subscriptionLifetimeLimit), or noLifetimeLimit.
func reviseSubscriptionParams(pi float64, lifetime, keepalive uint32, maxLifetimeMS float64) (float64, uint32, uint32) {
	if math.IsNaN(pi) || pi < minPublishingIntervalMS {
		pi = minPublishingIntervalMS
	}
	if pi > maxPublishingIntervalMS {
		pi = maxPublishingIntervalMS
	}
	if keepalive < minKeepAliveCount {
		keepalive = minKeepAliveCount
	}
	if keepalive > maxKeepAliveCount {
		keepalive = maxKeepAliveCount
	}
	if lifetime < minLifetimeCount {
		lifetime = minLifetimeCount
	}
	if lifetime > maxLifetimeCount {
		lifetime = maxLifetimeCount
	}
	// The smallest counts, a LifetimeCount of 3, take three publishing
	// intervals; whole milliseconds keep 3 × pi within the limit exactly.
	if most := math.Floor(maxLifetimeMS / 3); pi > most {
		pi = max(most, minPublishingIntervalMS)
	}
	// The most publishing intervals that fit, at least the smallest count:
	// the division may round up to a count one too many.
	fit := math.Floor(maxLifetimeMS / pi)
	if fit*pi > maxLifetimeMS {
		fit--
	}
	fit = max(fit, float64(minLifetimeCount))
	if fit < float64(lifetime) {
		lifetime = uint32(fit)
	}
	if most := math.Floor(fit / 3); most < float64(keepalive) {
		keepalive = uint32(most)
	}
	minLife := keepalive * 3
	if lifetime < minLife {
		lifetime = minLife
	}
	return pi, lifetime, keepalive
}

func NewSubscription() *Subscription {
	return &Subscription{
		//SeqNums:       map[uint32]struct{}{},
		NotifyChannel:      make(chan *ua.MonitoredItemNotification, 100),
		EventNotifyChannel: make(chan *ua.EventFieldList, 100),
		ModifyChannel:      make(chan *ua.ModifySubscriptionRequest, 2),
		shutdown:           make(chan struct{}),
	}
}

func (s *Subscription) Update(req *ua.ModifySubscriptionRequest) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.RevisedPublishingInterval = req.RequestedPublishingInterval
	s.RevisedLifetimeCount = req.RequestedLifetimeCount
	s.RevisedMaxKeepAliveCount = req.RequestedMaxKeepAliveCount
	s.MaxNotificationsPerPublish = req.MaxNotificationsPerPublish
	s.Priority = req.Priority
}

// ownedBy reports whether the subscription currently belongs to sess. It is
// false for a nil session and for a subscription without a session.
func (s *Subscription) ownedBy(sess *session) bool {
	own, _ := s.sessionChannel()
	if sess == nil || own == nil || sess.AuthTokenID == nil || own.AuthTokenID == nil {
		return false
	}
	return own.AuthTokenID.Equal(sess.AuthTokenID)
}

// timing returns the publishing interval and the keep-alive and lifetime
// counts under Mu; ModifySubscription may change them at any time.
func (s *Subscription) timing() (interval time.Duration, keepAlive, lifetime int) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return time.Duration(s.RevisedPublishingInterval * float64(time.Millisecond)),
		int(s.RevisedMaxKeepAliveCount), int(s.RevisedLifetimeCount)
}

// ackPublishAcknowledgements applies the SubscriptionAcknowledgements of a
// Publish request of sess and returns per-ack StatusCodes. Only the
// subscriptions of sess can be acknowledged: the subscription of another
// session is Bad_SubscriptionIdInvalid (Part 4 §5.14.5.4).
func (s *SubscriptionService) ackPublishAcknowledgements(sess *session, acks []*ua.SubscriptionAcknowledgement) []ua.StatusCode {
	if len(acks) == 0 {
		return []ua.StatusCode{}
	}
	results := make([]ua.StatusCode, len(acks))
	for i, ack := range acks {
		if ack == nil {
			results[i] = ua.StatusBadSubscriptionIDInvalid
			continue
		}
		s.Mu.Lock()
		sub, ok := s.Subs[ack.SubscriptionID]
		s.Mu.Unlock()
		if !ok || sub == nil || !sub.ownedBy(sess) {
			results[i] = ua.StatusBadSubscriptionIDInvalid
			continue
		}
		if sub.dropSentMessage(ack.SequenceNumber) {
			results[i] = ua.StatusOK
		} else {
			results[i] = ua.StatusBadSequenceNumberUnknown
		}
	}
	return results
}

func (s *Subscription) Start() {
	go s.run()

}

// sessionChannel returns the current session and secure channel under Mu.
// TransferSubscriptions may reassign these fields concurrently with run().
func (s *Subscription) sessionChannel() (*session, *uasc.SecureChannel) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.Session, s.Channel
}

// keepalive answers pubreq with a keep-alive.
func (s *Subscription) keepalive(pubreq PubReq) error {
	_, ch := s.sessionChannel()
	if ch == nil {
		return fmt.Errorf("subscription %d has no channel", s.ID)
	}

	// Keepalive: empty NotificationData, next sequence number (not consumed).
	msg := ua.NotificationMessage{
		SequenceNumber:   nextSequenceNumber(s.SequenceID),
		PublishTime:      time.Now(),
		NotificationData: []*ua.ExtensionObject{},
	}

	response := &ua.PublishResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      pubreq.Req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		SubscriptionID:           s.ID,
		MoreNotifications:        false,
		NotificationMessage:      &msg,
		AvailableSequenceNumbers: s.availableSequenceNumbers(),
		Results:                  pubreq.ackResults(),
		DiagnosticInfos:          []*ua.DiagnosticInfo{},
	}
	err := s.srv.srv.sendPublishResponse(pubreq.replyChannel(ch), pubreq.ID, response)
	if err != nil {
		return err
	}
	s.touchSession()
	return nil
}

// logKeepAlive logs the error of a keep-alive that could not be sent. The
// connection of its request is gone. That does not end the subscription: the
// client may come back and send new Publish requests until the lifetime
// expires (Part 4 §5.14.1.1).
func (s *Subscription) logKeepAlive(err error) {
	if err != nil {
		s.srv.srv.cfg.logger.Warn("problem sending keepalive", "sub_id", s.ID, "error", err)
	}
}

// touchSession restarts the timeout of the owning session after a Publish
// response was sent. A client whose only activity is waiting for Publish
// responses issues its next request only after the keep-alive interval,
// which may be longer than the session timeout; answering its Publish
// requests shows that the session is in use.
func (s *Subscription) touchSession() {
	if sess, _ := s.sessionChannel(); sess != nil {
		sess.touch()
	}
}

// resetLifetime restarts the lifetime counter: "Any Service call that uses the
// SubscriptionId or the processing of a Publish response resets the lifetime
// counter of this Subscription" (Part 4 §5.14.1.1). A call of a Session that
// the subscription is not assigned to does not (§5.14.1.2, Table 79 row 26).
func (s *Subscription) resetLifetime() { s.lifetimeCount.Store(0) }

// rearm restarts the publishing timer after a ModifySubscription.
func (s *Subscription) rearm(ticker *time.Ticker, update *ua.ModifySubscriptionRequest) {
	if update != nil {
		s.Update(update)
	}
	interval, _, _ := s.timing()
	ticker.Reset(interval)
}

// wake makes run look at the state of the subscription again.
func (s *Subscription) wake() {
	select {
	case s.NotifyChannel <- &ua.MonitoredItemNotification{}:
	default:
	}
}

// notifySample tells NotifyChannel of n, a sample queued for an item in
// Reporting mode, unless run serves the subscription.
func (s *Subscription) notifySample(n *ua.MonitoredItemNotification) {
	if s.serving.Load() {
		return
	}
	select {
	case s.NotifyChannel <- n:
	default:
	}
}

// enabled reports whether publishing is enabled.
func (s *Subscription) enabled() bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.publishingEnabled
}

// follow returns the session of the subscription, which was sess: it may have
// been transferred.
func (s *Subscription) follow(sess *session) *session {
	if cur, _ := s.sessionChannel(); cur != nil {
		return cur
	}
	return sess
}

// stays reports whether the subscription is in sess and has not moved since
// moves was read.
func (s *Subscription) stays(sess *session, moves uint32) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.moves == moves && (s.Session == sess || s.Session == nil)
}

// moveCount is the number of times the subscription moved to another session.
func (s *Subscription) moveCount() uint32 {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.moves
}

// giveBack queues pubreq, which the subscription took from the queue of sess
// before it left that session, again. If the session has no subscription any
// more nothing else would answer it.
func (s *Subscription) giveBack(sess *session, pubreq PubReq) {
	s.srv.srv.queuePublishRequest(sess, pubreq)
	s.srv.endPublishRequests(sess)
}

// usable reports whether the subscription can answer pubreq, which it took
// from the queue of sess.
func (s *Subscription) usable(sess *session, pubreq PubReq) bool {
	if s.srv.srv.publishAbandoned(pubreq) {
		// Its client has gone (HTTPS): a notification message sent there
		// would be lost.
		return false
	}
	if s.srv.srv.publishTimedOut(pubreq) {
		return false // answered with Bad_Timeout: the next one is used
	}
	if s.follow(sess) != sess {
		// The subscription left the session, which has others.
		s.giveBack(sess, pubreq)
		return false
	}
	return true
}

// this function should be run as a go-routine and will handle sending data out
// to the client at the correct rate assuming there are publish requests queued up.
// if the function returns it deletes the subscription.
func (s *Subscription) run() {
	s.seq.Store(s.SequenceID)
	s.serving.Store(true)
	defer s.serving.Store(false)

	// if this go routine dies, we need to delete ourselves.
	returned := false
	defer func() {
		// A panic here (for instance in a value function called while the
		// notifications are collected) ends this subscription only, as does
		// application code that ends the goroutine (runtime.Goexit).
		if r := recover(); r != nil {
			logPanic(s.srv.srv.cfg.logger, "running a subscription", r, "sub_id", s.ID)
		} else if !returned {
			s.srv.srv.cfg.logger.Error("application code ended the goroutine of a subscription (runtime.Goexit): the subscription is deleted", "sub_id", s.ID)
		}
		s.srv.srv.cfg.logger.Info("subscription shutting down", "sub_id", s.ID)
		s.srv.DeleteSubscription(s.ID)
	}()
	s.publish()
	returned = true
}

// publish is the loop of run: it returns when the subscription ends.
func (s *Subscription) publish() {

	// A subscription created with an invalid session token will have a nil
	// Session. Fail fast rather than panicking inside the select.
	// Session/Channel may be reassigned by TransferSubscriptions under Mu.
	sess, ch := s.sessionChannel()
	if sess == nil {
		s.srv.srv.cfg.logger.Warn("subscription has no session, shutting down", "sub_id", s.ID)
		return
	}
	if ch == nil {
		s.srv.srv.cfg.logger.Warn("subscription has no channel, shutting down", "sub_id", s.ID)
		return
	}

	keepaliveCounter := 0
	// messageSent is MessageSent of the state table: "either a
	// NotificationMessage or a keep-alive Message is sent out the first time
	// the publishing timer expires" (Part 4 §5.14.1.3).
	messageSent := false
	// lifetimeEnds counts a publishing cycle without a Publish request and
	// reports whether the lifetime of the subscription ends with it: "when
	// this counter reaches the value calculated for the lifetime" (§5.14.1.1).
	lifetimeEnds := func() bool {
		_, _, maxLifetime := s.timing()
		return int(s.lifetimeCount.Add(1)) >= maxLifetime
	}
	interval, _, _ := s.timing()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	s.Mu.Lock()
	s.T = ticker
	s.Mu.Unlock()

	// unsent is a notification message whose Publish response could not be
	// sent because the connection of its Publish request was gone (a request
	// may be queued just before its channel closes). It goes out with the
	// next Publish request: otherwise the client learns of it only from the
	// sequence number of a later message, which may be a keep-alive many
	// publishing intervals away.
	var unsent *ua.NotificationMessage

	// moreNotifications is MoreNotifications of the state table: the last
	// response said that there are more, which go out with the next Publish
	// request, at once (Part 4 §5.14.1.2 case (a), Table 79 row 5;
	// §5.14.1.4 ReturnNotifications).
	moreNotifications := false

	// This is the master run event loop.  It has effectively 3 states that it can be in.  The first two are designated with
	// the labels L0, and L2.  Everything after the L2 loop is the third state where we send any pending notifications.
	// The states always go L0 -> L2 -> Sending -> L0.  L0 and L2 are both places where we wait so they are done as for loops with
	// breaks to go to the next state.
	// The sending state always runs to completion.
	//
	// L0 waits for our notification interval to expire.  Any notifications that come in
	// while waiting will be stored in the publishQueue.  Once the interval expires, we'll move on to L2 if we've got notifications.
	// In L2 we wait for a publish request, also for a keep-alive that is due.  If we get one, we'll publish the notifications
	// in the publishQueue.  If we don't get a publish request, we'll continue to count intervals without a publish request.
	//
	// Notifications that did not fit into the last message do not wait for the interval: with moreNotifications L0 takes the
	// next publish request and goes to sending.
	//
	// In L0 and L2, If we get to the lifetime count without a publish request, we'll kill the subscription.
	for {
		// Refresh session/channel each loop so TransferSubscriptions takes effect.
		sess, ch = s.sessionChannel()
		if sess == nil || ch == nil {
			s.srv.srv.cfg.logger.Warn("subscription lost session/channel, shutting down", "sub_id", s.ID)
			return
		}

		// NotifyChannel wakes are ignored: the samples live in
		// per-monitored-item queues (Part 4 QueueSize / DiscardOldest), and
		// those alone tell whether there is something to publish. A wake
		// outlives its sample when the sample is published, or its item
		// deleted, before the wake is read.
		if unsent != nil && !s.retransmittable(unsent.SequenceNumber) {
			// Acknowledged after a Republish, or evicted: the client has it
			// or can no longer get it.
			unsent = nil
		}

		// Collect notifications until our publication interval is ready
		var pubreq PubReq
		taken := false
	L0:
		for {
			var more <-chan PubReq
			if moreNotifications && s.enabled() {
				more = sess.PublishRequests
			}
			select {
			case <-s.shutdown:
				return
			case pubreq = <-more:
				switch {
				case !s.usable(sess, pubreq):
					sess = s.follow(sess)
				case !s.enabled():
					// "Receive Publish Request && PublishingEnabled ==
					// FALSE: EnqueuePublishingReq()" (row 4).
					s.srv.srv.queuePublishRequest(sess, pubreq)
				default:
					taken = true
					break L0
				}
			case <-s.NotifyChannel:
			case evt := <-s.EventNotifyChannel:
				s.queueLooseEvent(evt)
			case <-ticker.C:
				// TransferSubscriptions may have moved the subscription to
				// another session while this loop was waiting. Follow it, so
				// the Publish requests of the new session are the ones served.
				sess = s.follow(sess)
				enabled := s.enabled()
				_, maxKeepAlive, _ := s.timing()

				// The lifetime counter counts consecutive publishing cycles
				// without a Publish request to answer (Part 4 §5.14.1.1). It
				// has to run in every cycle, not only when a keep-alive is
				// due: otherwise an idle subscription whose client vanished
				// lives for keep-alive × lifetime cycles, i.e. practically
				// forever with common parameters.
				if len(sess.PublishRequests) == 0 {
					if lifetimeEnds() {
						s.srv.srv.cfg.logger.Warn("subscription timed out", "sub_id", s.ID)
						s.announceExpiry(sess)
						return
					}
				} else {
					s.resetLifetime()
				}

				// The intervals of the AggregateFilters that have completed
				// are calculated when the publishing timer expires (Part 4
				// §7.22.4).
				s.srv.srv.MonitoredItemService.calculateAggregates(s.ID, time.Now())
				hasQueued := unsent != nil || s.srv.srv.MonitoredItemService.PendingReportableNotifications(s.ID)
				idle := !hasQueued && !s.pendingEvents()
				if idle {
					s.srv.srv.MonitoredItemService.endTriggers(s.ID)
				}
				if idle || !enabled {
					// The first message "is sent at the end of the first
					// publishing cycle", a keep-alive if there is nothing to
					// report, later ones "when the maximum keep-alive count
					// is reached" (Part 4 §5.14.1.1).
					keepaliveCounter++
					if messageSent && keepaliveCounter < maxKeepAlive {
						s.enter(publishKeepAlive)
						continue // nothing to publish this interval
					}
					pubreq, ok := s.srv.srv.takePublishRequest(sess)
					if !ok {
						// "if there are no Publish requests queued, the
						// Server waits for the next one to be received and
						// sends the keep-alive immediately".
						s.enter(publishLate)
						break L0
					}
					if messageSent {
						s.enter(publishKeepAlive)
					} else {
						s.enter(publishNormal) // row 7 of the state table
					}
					keepaliveCounter, messageSent = 0, true
					s.resetLifetime()
					s.logKeepAlive(s.keepalive(pubreq))
					continue
				}
				if len(sess.PublishRequests) == 0 {
					s.enter(publishLate)
				} else {
					s.enter(publishNormal)
				}
				break L0
			case update := <-s.ModifyChannel:
				s.rearm(ticker, update)
			}
		}

	L2:
		for !taken {
			select {
			case <-s.shutdown:
				return
			case pubreq = <-sess.PublishRequests:
				if s.usable(sess, pubreq) {
					break L2
				}
				sess = s.follow(sess)
			case update := <-s.ModifyChannel:
				s.rearm(ticker, update)
			case <-s.NotifyChannel:
			case evt := <-s.EventNotifyChannel:
				s.queueLooseEvent(evt)

			case <-ticker.C:
				// See L0: keep following a transferred subscription.
				sess = s.follow(sess)
				s.srv.srv.MonitoredItemService.calculateAggregates(s.ID, time.Now())
				s.enter(publishLate)
				if lifetimeEnds() {
					s.srv.srv.cfg.logger.Warn("subscription timed out", "sub_id", s.ID)
					s.announceExpiry(sess)
					return
				}
			}
		}
		s.resetLifetime()
		keepaliveCounter, messageSent = 0, true

		// select picks at random among ready cases: the Publish request may
		// have been taken while events emitted before it were still in the
		// channel. They belong in this notification message, in order.
		s.drainEvents()

		if !s.enabled() {
			// A keep-alive was due, or publishing was disabled while the
			// subscription waited (row 11 of the state table).
			s.enter(publishKeepAlive)
			s.logKeepAlive(s.keepalive(pubreq))
			continue
		}

		var (
			msg                  ua.NotificationMessage
			finalItems           []*ua.MonitoredItemNotification
			moreData, moreEvents bool
		)
		// The access rights of the items are those of the session the
		// subscription is in: the message goes there.
		moves := s.moveCount()
		var again *ua.NotificationMessage
		if unsent != nil {
			// The session may be another one than the message was made for,
			// and may not receive what it has.
			again, unsent = s.resendable(unsent.SequenceNumber), nil
		}
		moreNotifications = false
		if again != nil {
			msg = *again
			moreData = s.srv.srv.MonitoredItemService.PendingReportableNotifications(s.ID)
			moreEvents = s.pendingEvents()
			s.srv.srv.cfg.logger.Debug("resending publish response", "sub_id", s.ID, "sequence_id", msg.SequenceNumber)
		} else {
			s.Mu.Lock()
			maxNotif := s.MaxNotificationsPerPublish
			s.Mu.Unlock()
			var from []*MonitoredItem
			limits := s.messageLimits(sess, pubreq.replyChannel(ch))
			finalItems, from, moreData = s.srv.srv.MonitoredItemService.drainReadable(s.ID, maxNotif, limits)
			sent := sentValues(finalItems, from)

			// MaxNotificationsPerPublish bounds data and event
			// notifications together (Part 4 §5.14.2.2); the data
			// notifications go first.
			var events []*ua.EventFieldList
			var sentEvents []sentItem
			left := math.MaxInt
			if maxNotif != 0 {
				left = intOfUint32(maxNotif) - len(finalItems)
			}
			if left > 0 && !moreData {
				events, sentEvents, moreEvents = s.takeEvents(left, limits, notificationsSize(finalItems))
			} else {
				moreEvents = s.pendingEvents()
			}
			s.srv.srv.MonitoredItemService.endTriggers(s.ID)
			eo := make([]*ua.ExtensionObject, 0, 2)
			if len(finalItems) > 0 {
				dcn := ua.DataChangeNotification{
					MonitoredItems:  finalItems,
					DiagnosticInfos: []*ua.DiagnosticInfo{},
				}
				dcnEO := ua.NewExtensionObject(&dcn)
				dcnEO.UpdateMask()
				eo = append(eo, dcnEO)
			}
			if len(events) > 0 {
				enl := ua.EventNotificationList{
					Events: events,
				}
				enlEO := ua.NewExtensionObject(&enl)
				enlEO.UpdateMask()
				eo = append(eo, enlEO)
			}

			if len(eo) == 0 {
				// What was queued when the publishing timer expired is gone
				// (its items were deleted, or left the Reporting mode, while
				// the subscription waited for a Publish request): the
				// request gets a keep-alive (Part 4 §5.14.1.2, state table
				// row 11), which carries the next sequence number and does
				// not use it up (§5.14.1.1).
				s.enter(publishKeepAlive)
				s.logKeepAlive(s.keepalive(pubreq))
				continue
			}

			s.SequenceID = nextSequenceNumber(s.SequenceID)
			s.seq.Store(s.SequenceID)
			s.srv.srv.cfg.logger.Debug("got publish request", "sub_id", s.ID, "sequence_id", s.SequenceID)
			msg = ua.NotificationMessage{
				SequenceNumber:   s.SequenceID,
				PublishTime:      time.Now(),
				NotificationData: eo,
			}
			s.storeSentMessage(&msg, append(sent, sentEvents...))
		}

		if !s.stays(sess, moves) {
			// The session it went to gets the message, if it may receive
			// what it has.
			s.giveBack(sess, pubreq)
			unsent = &msg
			continue
		}

		s.enter(publishNormal)
		response := &ua.PublishResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      pubreq.Req.RequestHeader.RequestHandle,
				ServiceResult:      ua.StatusOK,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
			SubscriptionID:           s.ID,
			MoreNotifications:        moreData || moreEvents,
			NotificationMessage:      &msg,
			AvailableSequenceNumbers: s.availableSequenceNumbers(),
			Results:                  pubreq.ackResults(),
			DiagnosticInfos:          []*ua.DiagnosticInfo{},
		}
		// Re-read channel in case TransferSubscriptions reassigned it.
		_, ch = s.sessionChannel()
		if ch == nil {
			s.srv.srv.cfg.logger.Warn("subscription has no channel after transfer, shutting down", "sub_id", s.ID)
			return
		}
		err := s.srv.srv.sendPublishResponse(pubreq.replyChannel(ch), pubreq.ID, response)
		if err != nil {
			// The connection of this Publish request is gone. The message
			// stays in the retransmission queue, so a client that reconnects
			// can fetch it with Republish; the subscription itself lives on
			// until its lifetime expires (Part 4 §5.14.1.1).
			s.srv.srv.cfg.logger.Warn("problem sending publish response", "sub_id", s.ID, "error", err)
			unsent = &msg
			continue
		}
		s.srv.srv.cfg.logger.Debug("published items", "count", len(finalItems), "more", moreData, "sub_id", s.ID)
		s.touchSession()

		moreNotifications = moreData || moreEvents
	}
}

//PublishRequest_Encoding_DefaultBinary

// drainEvents queues the events waiting in EventNotifyChannel without
// blocking.
func (s *Subscription) drainEvents() {
	for {
		select {
		case evt := <-s.EventNotifyChannel:
			s.queueLooseEvent(evt)
		default:
			return
		}
	}
}

// intOfUint32 converts a UInt32 count or limit of a request to an int.
// Where int has 32 bits, a value above math.MaxInt32 has no int value and
// becomes math.MaxInt, which no count of the server reaches.
func intOfUint32(n uint32) int {
	if uint64(n) > uint64(math.MaxInt) {
		return math.MaxInt
	}
	return int(n)
}
