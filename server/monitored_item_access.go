// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// Access rights of data MonitoredItems.
//
// "When a user adds a monitored item that the user is denied read access to,
// the add operation for the item shall succeed and the bad status
// Bad_NotReadable or Bad_UserAccessDenied shall be returned in the Publish
// response. This is the same behaviour for the case where the access rights
// are changed after the call to CreateMonitoredItems. If the access rights
// change to read rights, the Server shall start sending data for the
// MonitoredItem" (Part 4 §5.13.2.1). "A Server shall re-evaluate the
// permissions of all MonitoredItems in Subscriptions assigned to the Session
// after a user identity change" (§5.7.3.1).
//
// The rights are those of the session and the channel the Subscription has
// at the time. They are checked
//   - for every sample, before the value is read: without them the sample is
//     the status (takeSample);
//   - for every Notification taken for a Publish response, as they may have
//     changed since the sample (withoutDenied);
//   - for every value of a NotificationMessage that is sent again, with
//     Republish or after its connection was gone (Subscription.resendable).
//
// The result of CreateMonitoredItems and ModifyMonitoredItems does not tell
// the DataType of a Variable the user may not read: a deadband of such an
// item is checked against it with the first sample the user may read
// (resolveFilter). "Servers should return all other errors defined in
// 5.13.2.4 as CreateMonitoredItems results but all possible errors are
// allowed to be returned in the Publish response" (§5.13.2.1).
//
// The second and third check make the first one an optimization as far as
// values are concerned: no value leaves the server that the user may not
// read. A change of the rights the server knows about makes the items due
// for a sample (reevaluate), which reports the status or the value; one it
// does not know about, of an AccessController of the application, is
// reported with the next sample or Publish response of the item.

// deniedInPublish reports whether st, why a session may not monitor a node,
// is reported in the Publish response; any other status is the result of
// CreateMonitoredItems: "Servers should return all other errors defined in
// 5.13.2.4 as CreateMonitoredItems results" (Part 4 §5.13.2.1).
func deniedInPublish(rv *ua.ReadValueID, st ua.StatusCode) bool {
	return rv.AttributeID != ua.AttributeIDEventNotifier &&
		(st == ua.StatusBadUserAccessDenied || st == ua.StatusBadNotReadable)
}

// itemAccess returns the status of reading what the data item monitors for
// the session and the channel of its Subscription. The AccessController is
// asked; it must not be called with a lock held. One that panics denies.
func (s *MonitoredItemService) itemAccess(item *MonitoredItem, what string) ua.StatusCode {
	st, _ := s.boundItemAccess(item, what)
	return st
}

// boundItemAccess is itemAccess and what its decision is bound to: the value
// of an item that it allows is read from that Node. A decision of the
// application holds for the session, its Roles, the permissions and the Node
// as they were when it was asked (decision_binding.go); the item is denied
// with Bad_UserAccessDenied when one of them changed meanwhile, and is
// Bad_NodeIdUnknown when its Node was deleted meanwhile with no other in its
// place, the status of a sample of a Node that does not exist. A decision that
// the library makes alone is kept (access_cache.go).
func (s *MonitoredItemService) boundItemAccess(item *MonitoredItem, what string) (st ua.StatusCode, bound decisionBinding) {
	if s.SubService == nil || item.Sub == nil || item.Req == nil {
		return ua.StatusOK, bound // a Subscription has a service, its items have it and a request
	}
	srv := s.SubService.srv
	if item.exited.Load() {
		return ua.StatusBadInternalError, bound
	}
	sess, sc := item.Sub.access()
	if k := srv.keptAccessOf(item, sess, sc); k != nil {
		return k.st, bound
	}
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(srv.cfg.logger, "checking the access of a monitored item", r)
			st = ua.StatusBadUserAccessDenied
		} else if !returned {
			srv.itemExited(item, "checking the access of a monitored item")
		}
	}()
	rv := item.Req.ItemToMonitor
	keep := srv.beginKept(item, sess, sc)
	if srv.asksApplication() && rv != nil && rv.AttributeID != ua.AttributeIDEventNotifier {
		bound = srv.bindDecision(srv.liveSession(sess), readPermission(rv.AttributeID), rv.NodeID)
	}
	d := srv.decideOffWorker(sess, what, func(ctx context.Context) ua.StatusCode {
		return srv.monitorAccess(ctx, sc, sess, rv)
	})
	if d.exited {
		srv.itemExited(item, "checking the access of a monitored item")
	}
	st = d.st
	if st == ua.StatusOK && bound.bound {
		switch held := srv.holdsUnlessDeleted(&bound, bound.op); held {
		case ua.StatusOK, ua.StatusBadNodeIDUnknown:
			st = held
		default:
			st = ua.StatusBadUserAccessDenied
		}
	}
	if keep != nil {
		keep.st = st
		item.kept.Store(keep)
	}
	returned = true
	return st, bound
}

// itemExited records that application code asked about item ended the
// goroutine (runtime.Goexit) while what says what it was asked. The item
// fails closed from then on: it is not asked about any more, a data item
// reports Bad_InternalError and an event item receives no events.
func (s *Server) itemExited(item *MonitoredItem, what string) {
	if item.exited.CompareAndSwap(false, true) {
		s.cfg.logger.Error("application code ended its goroutine (runtime.Goexit) while "+what+": the item reports Bad_InternalError",
			"item_id", item.ID)
	}
}

// monitorAccess returns the status of reading what a data item for rv would
// monitor: that of checkMonitorRead and, for a value, of the AccessLevel.
func (s *Server) monitorAccess(ctx context.Context, sc *uasc.SecureChannel, sess *session, rv *ua.ReadValueID) ua.StatusCode {
	if st := s.checkMonitorRead(ctx, sc, sess, rv); st != ua.StatusOK {
		return st
	}
	if rv.AttributeID != ua.AttributeIDValue {
		return ua.StatusOK
	}
	n := s.Node(rv.NodeID)
	if _, ok := n.nodeNamespace(); !ok {
		return ua.StatusOK
	}
	return n.AccessStatus(ua.AccessLevelTypeCurrentRead)
}

// modifyCheck is what checkItemsToModify finds about an item to modify: the
// item, nil when sub has none of its id, and its new filter.
type modifyCheck struct {
	item   *MonitoredItem
	filter itemFilter
}

// checkItemsToModify finds the items of sub to modify and checks their new
// filters, without s.Mu: the deadband of a data item the user may read is
// checked against its Variable, that of one the user may not when the user
// may (resolveFilter).
func (s *MonitoredItemService) checkItemsToModify(sub *Subscription, items []*ua.MonitoredItemModifyRequest) []modifyCheck {
	checks := make([]modifyCheck, len(items))
	s.Mu.Lock()
	for i, it := range items {
		if it != nil {
			checks[i].item = s.itemOf(sub, it.MonitoredItemID)
		}
	}
	s.Mu.Unlock()
	for i, it := range items {
		mi := checks[i].item
		if mi == nil || it.RequestedParameters == nil {
			continue
		}
		// An item's ItemToMonitor and kind never change.
		rv := mi.Req.ItemToMonitor
		denied := false
		if f, _ := uncheckedDataChangeFilter(rv, it.RequestedParameters.Filter); !mi.isEvent && f.unchecked != nil {
			denied = deniedInPublish(rv, s.itemAccess(mi, accessOnModify))
		}
		checks[i].filter = s.checkFilter(rv, it.RequestedParameters, mi.isEvent, denied)
	}
	return checks
}

// access returns the session of the Subscription and the channel that
// session is on.
func (s *Subscription) access() (*session, *uasc.SecureChannel) {
	sess, sc := s.sessionChannel()
	if sess != nil {
		if ch := sess.channel.Load(); ch != nil {
			sc = ch
		}
	}
	return sess, sc
}

// deniedValue is the sample of an item that may not be read.
func deniedValue(st ua.StatusCode) *ua.DataValue {
	return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: st}
}

// setAccess records the access rights of item, as they were found at now.
// When they are gone, nothing that was read before is reported; the
// intervals of an AggregateFilter start again when they come back. Caller
// must hold s.Mu.
func (item *MonitoredItem) setAccess(st ua.StatusCode, now time.Time) {
	if item.denied == st {
		return
	}
	item.denied = st
	if item.agg != nil {
		item.agg.restart(now)
	}
	if st != ua.StatusOK {
		item.clearQueue()
		item.setLastSent(nil)
		item.forgetLast()
	}
	item.settle()
}

// withoutDenied returns the notifications out, taken from the queues of
// items (out[i] from that of items[i]), with those of an item whose access
// rights are gone replaced by one that has the status. Caller must not hold
// s.Mu.
func (s *MonitoredItemService) withoutDenied(out []*ua.MonitoredItemNotification, items []*MonitoredItem) ([]*ua.MonitoredItemNotification, []*MonitoredItem) {
	// Those of an item follow each other: the queues are drained in turn.
	var access map[*MonitoredItem]ua.StatusCode // of the items that are denied
	for i, item := range items {
		if i > 0 && item == items[i-1] {
			continue
		}
		if st := s.itemAccess(item, accessOnPublish); st != ua.StatusOK {
			if access == nil {
				access = make(map[*MonitoredItem]ua.StatusCode)
			}
			access[item] = st
		}
	}
	if len(access) == 0 {
		return out, items
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()
	now := time.Now()
	replaced := make(map[*MonitoredItem]bool)
	var kept []*ua.MonitoredItemNotification
	var keptItems []*MonitoredItem
	for i, n := range out {
		item := items[i]
		if st, denied := access[item]; denied {
			if replaced[item] {
				continue
			}
			replaced[item] = true
			n = item.deniedNotification(st, now)
		}
		kept, keptItems = append(kept, n), append(keptItems, item)
	}
	return kept, keptItems
}

// deniedNotification ends the reports of item, whose access rights st were
// found at now, and returns the notification that tells so. Caller must hold
// s.Mu.
func (item *MonitoredItem) deniedNotification(st ua.StatusCode, now time.Time) *ua.MonitoredItemNotification {
	item.setAccess(st, now)
	// The rights may have been found before: what is queued was read after
	// they came back for a while, or is the status already.
	item.clearQueue()
	dv := deniedValue(st)
	item.setLast(stateOf(dv))
	dv.ServerTimestamp = now
	dv.EncodingMask |= ua.DataValueServerTimestamp
	_ = ua.ApplyTimestampsToReturn(dv, item.timestampsToReturn)
	item.setLastSent(&ua.MonitoredItemNotification{ClientHandle: item.Req.RequestedParameters.ClientHandle, Value: dv})
	return item.lastSent
}

// reevaluate checks the access rights of the data items that match accepts,
// after the rights may have changed. An item whose rights did change, or
// whose value depends on the roles of the session, becomes due for a sample.
// match is called with s.Mu held. The AccessController is called: the caller
// holds no lock.
func (s *MonitoredItemService) reevaluate(match func(*MonitoredItem) bool) {
	s.Mu.Lock()
	var items []*MonitoredItem
	for _, item := range s.Items {
		if !item.isEvent && item.Sub != nil && item.Mode != ua.MonitoringModeDisabled && match(item) {
			items = append(items, item)
		}
	}
	s.Mu.Unlock()

	for _, item := range items {
		rv := item.Req.ItemToMonitor
		byRoles := s.SubService.srv.readsSession(rv.NodeID, rv.AttributeID)
		st := s.itemAccess(item, accessOnChange)
		s.Mu.Lock()
		if s.Items[item.ID] == item && item.Mode != ua.MonitoringModeDisabled {
			s.accessChanged(item, st, byRoles)
		}
		s.Mu.Unlock()
	}
}

// accessChanged makes item due for a sample if its access rights are st now
// and were others, or if its value depends on the roles of the session
// (byRoles), which may be others. Caller must hold s.Mu.
func (s *MonitoredItemService) accessChanged(item *MonitoredItem, st ua.StatusCode, byRoles bool) {
	if byRoles {
		// What was read for the roles the session had is not reported, nor
		// is a sample that was begun with them.
		item.clearQueue()
		item.setLastSent(nil)
		item.forgetLast()
		item.sampleDone = item.sampleSeq
	}
	switch {
	case item.reading > 0:
		// The sample that is being read may have been checked before.
		item.resample = true
	case byRoles || st != item.denied:
		s.deferSample(item, time.Now())
	}
}

// ofSession matches the items of the Subscriptions of sess, for reevaluate.
func ofSession(sess *session) func(*MonitoredItem) bool {
	return func(item *MonitoredItem) bool {
		own, _ := item.Sub.sessionChannel()
		return own == sess
	}
}

// reevaluateItems re-evaluates the data items that match accepts; see
// [MonitoredItemService.reevaluate].
func (s *Server) reevaluateItems(match func(*MonitoredItem) bool) {
	if m := s.monitoredItems(); m != nil {
		m.reevaluate(match)
	}
}

// sentItem is what a NotificationMessage has of a MonitoredItem that needs
// access rights: a value or, with event, an event.
type sentItem struct {
	item  *MonitoredItem
	event *BaseEvent
}

// sentValues returns the items whose values the notifications out, taken
// from the queues of items, have.
func sentValues(out []*ua.MonitoredItemNotification, items []*MonitoredItem) []sentItem {
	if len(out) == 0 {
		return nil
	}
	sent := make([]sentItem, 0, len(out))
	for i, n := range out {
		if n.Value != nil && n.Value.Value != nil {
			sent = append(sent, sentItem{item: items[i]})
		}
	}
	return sent
}

// keptItems returns sent without the repetitions of a value item right after
// another value of it: resendable checks the access of an item once, at its
// first value, so the checks are the same. The slice has the length it needs.
func keptItems(sent []sentItem) []sentItem {
	repeats := func(i int) bool {
		return i > 0 && sent[i].event == nil && sent[i-1].event == nil && sent[i].item == sent[i-1].item
	}
	n := 0
	for i := range sent {
		if !repeats(i) {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	out := make([]sentItem, 0, n)
	for i, x := range sent {
		if !repeats(i) {
			out = append(out, x)
		}
	}
	return out
}

// mayReceiveNow is mayReceive; an AccessController that panics denies, one
// that ends the goroutine (runtime.Goexit) denies this event and the later
// ones of the item.
func (s *Server) mayReceiveNow(item *MonitoredItem, event *BaseEvent) bool {
	return s.mayReceiveNowCtx(context.Background(), item, event)
}

// mayReceiveNowCtx is mayReceiveNow with the AccessController asked under ctx.
func (s *Server) mayReceiveNowCtx(ctx context.Context, item *MonitoredItem, event *BaseEvent) (ok bool) {
	if item.exited.Load() {
		return false
	}
	returned := false
	defer func() {
		if r := recover(); r != nil {
			logPanic(s.cfg.logger, "checking the access of an event item", r)
			ok = false
		} else if !returned {
			s.itemExited(item, "checking the access of an event item")
		}
	}()
	ok = s.mayReceiveCtx(ctx, item, event)
	returned = true
	return ok
}

// eventSendable reports whether the queued or sent event may be sent for item
// now (mayReceiveNow, mayStillSee) and with its values (maySeeNow). The
// decision is bound to the session, its Roles, the permissions and the Nodes
// of the notifier, the EventType and the SourceNode: one that a change of them
// overtook does not send the event, and is not made again.
func (s *Server) eventSendable(item *MonitoredItem, event *BaseEvent) (send, values bool) {
	sess, _ := item.Sub.access()
	var notifier *ua.NodeID
	if item.Req != nil && item.Req.ItemToMonitor != nil {
		notifier = item.Req.ItemToMonitor.NodeID
	}
	b := s.bindDecision(s.liveSession(sess), ua.PermissionTypeReceiveEvents, notifier, event.EventType, event.SourceNode)
	// The application decides off the publishing worker.
	shown := make(chan bool, 1)
	d := s.decideOffWorker(sess, accessOnEventPublish, func(ctx context.Context) ua.StatusCode {
		if !s.mayReceiveNowCtx(ctx, item, event) || !s.mayStillSee(ctx, item, event) {
			return ua.StatusBadUserAccessDenied
		}
		shown <- s.maySeeNow(ctx, item, event)
		return ua.StatusOK
	})
	if d.exited {
		s.itemExited(item, "checking the access of an event item")
	}
	if d.st != ua.StatusOK {
		return false, false
	}
	values = <-shown
	if s.holds(&b, ua.PermissionTypeReceiveEvents) != ua.StatusOK {
		return false, false
	}
	return true, values
}

// resendable returns the message with the sequence number seq of the
// retransmission queue, nil if it is not there. A message with something
// that the session may not receive any more is removed and not sent again.
// Caller must not hold s.Mu.
func (s *Subscription) resendable(seq uint32) *ua.NotificationMessage {
	m, ok := s.sentMessage(seq)
	if !ok {
		return nil
	}
	checked := make(map[*MonitoredItem]bool)
	for _, x := range m.items {
		ok := true
		switch {
		case x.event != nil:
			send, values := s.srv.srv.eventSendable(x.item, x.event)
			ok = send && values
		case !checked[x.item]:
			checked[x.item] = true
			ok = s.srv.srv.MonitoredItemService.itemAccess(x.item, accessOnPublish) == ua.StatusOK
		}
		if !ok {
			if s.dropSentMessage(seq) {
				s.countDiscarded()
			}
			return nil
		}
	}
	return m.message()
}
