// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// conditionAction is a method that refers to an event of the condition.
type conditionAction int

const (
	actionAcknowledge conditionAction = iota
	actionConfirm
	actionAddComment
)

// registerMethods references the methods of the condition's type from the
// instance (as for the PubSub objects, the instances share the method nodes
// of namespace 0) and registers their handlers. The methods are those of the
// generated contracts (package uamethod), whose Events are the audit events
// of the calls.
func (c *Condition) registerMethods() {
	// ConditionType (Part 9 §5.5.4 - §5.5.6)
	c.serve(uamethod.ConditionTypeEnable, c.enableMethod(true))
	c.serve(uamethod.ConditionTypeDisable, c.enableMethod(false))
	c.serve(uamethod.ConditionTypeAddComment, c.actionMethod(actionAddComment))
	if c.isAck {
		// AcknowledgeableConditionType (Part 9 §5.7.3, §5.7.4)
		c.serve(uamethod.AcknowledgeableConditionTypeAcknowledge, c.actionMethod(actionAcknowledge))
		if c.cfg.Confirmable {
			c.serve(uamethod.AcknowledgeableConditionTypeConfirm, c.actionMethod(actionConfirm))
		}
	}
	if c.isDialog {
		// DialogConditionType (Part 9 §5.6.3, §5.6.4)
		c.serve(uamethod.DialogConditionTypeRespond, c.respondMethod(respondArgs))
		c.serve(uamethod.DialogConditionTypeRespond2, c.respondMethod(respond2Args))
	}
	if c.isAlarm {
		// AlarmConditionType (Part 9 §5.8.5 - §5.8.16)
		for _, m := range []struct {
			method  *uamethod.Method
			op      alarmOp
			on      bool
			comment commentDecoder
		}{
			{uamethod.AlarmConditionTypeSuppress, opSuppress, c.cfg.Suppressible, nil},
			{uamethod.AlarmConditionTypeSuppress2, opSuppress, c.cfg.Suppressible, commentArgs[uamethod.AlarmConditionTypeSuppress2Input](uamethod.AlarmConditionTypeSuppress2)},
			{uamethod.AlarmConditionTypeUnsuppress, opUnsuppress, c.cfg.Suppressible, nil},
			{uamethod.AlarmConditionTypeUnsuppress2, opUnsuppress, c.cfg.Suppressible, commentArgs[uamethod.AlarmConditionTypeUnsuppress2Input](uamethod.AlarmConditionTypeUnsuppress2)},
			{uamethod.AlarmConditionTypeRemoveFromService, opRemoveFromService, c.cfg.Serviceable, nil},
			{uamethod.AlarmConditionTypeRemoveFromService2, opRemoveFromService, c.cfg.Serviceable, commentArgs[uamethod.AlarmConditionTypeRemoveFromService2Input](uamethod.AlarmConditionTypeRemoveFromService2)},
			{uamethod.AlarmConditionTypePlaceInService, opPlaceInService, c.cfg.Serviceable, nil},
			{uamethod.AlarmConditionTypePlaceInService2, opPlaceInService, c.cfg.Serviceable, commentArgs[uamethod.AlarmConditionTypePlaceInService2Input](uamethod.AlarmConditionTypePlaceInService2)},
			{uamethod.AlarmConditionTypeSilence, opSilence, c.cfg.Silenceable, nil},
			{uamethod.AlarmConditionTypeReset, opReset, c.cfg.Latching, nil},
			{uamethod.AlarmConditionTypeReset2, opReset, c.cfg.Latching, commentArgs[uamethod.AlarmConditionTypeReset2Input](uamethod.AlarmConditionTypeReset2)},
		} {
			if m.on {
				c.serve(m.method, c.alarmMethod(m.op, m.comment))
			}
		}
		c.serve(uamethod.AlarmConditionTypeGetGroupMemberships, c.groupMembershipsMethod)
	}
	if c.shelvingID != nil {
		// ShelvedStateMachineType (Part 9 §5.8.17.2 - §5.8.17.7). The
		// methods of the AlarmConditionType's ShelvingState are accepted
		// too, and the ConditionId as the ObjectId of the calls: "all
		// Servers shall also allow Clients to call the Unshelve Method by
		// specifying ConditionId as the ObjectId" (§5.8.17.2; so §5.8.17.4
		// and §5.8.17.6 for TimedShelve and OneShotShelve).
		for _, m := range []struct {
			method *uamethod.Method
			inst   uint32
			state  ShelvingState
			args   shelveDecoder
		}{
			{uamethod.ShelvedStateMachineTypeUnshelve, id.AlarmConditionTypeShelvingStateUnshelve, Unshelved, noShelveArgs},
			{uamethod.ShelvedStateMachineTypeOneShotShelve, id.AlarmConditionTypeShelvingStateOneShotShelve, OneShotShelved, noShelveArgs},
			{uamethod.ShelvedStateMachineTypeTimedShelve, id.AlarmConditionTypeShelvingStateTimedShelve, TimedShelved, timedShelveArgs},
			{uamethod.ShelvedStateMachineTypeUnshelve2, id.AlarmConditionTypeShelvingStateUnshelve2, Unshelved, shelve2Args[uamethod.ShelvedStateMachineTypeUnshelve2Input](uamethod.ShelvedStateMachineTypeUnshelve2)},
			{uamethod.ShelvedStateMachineTypeOneShotShelve2, id.AlarmConditionTypeShelvingStateOneShotShelve2, OneShotShelved, shelve2Args[uamethod.ShelvedStateMachineTypeOneShotShelve2Input](uamethod.ShelvedStateMachineTypeOneShotShelve2)},
			{uamethod.ShelvedStateMachineTypeTimedShelve2, id.AlarmConditionTypeShelvingStateTimedShelve2, TimedShelved, timedShelve2Args},
		} {
			if on := c.srv.Node(c.shelvingID); on != nil {
				c.srv.addMethodRef(on, m.method.ID)
			}
			h := c.shelveMethod(m.state, m.args)
			for _, obj := range []*ua.NodeID{c.shelvingID, c.id} {
				c.handle(obj, m.method, m.method.NodeID(0), h)
				c.handle(obj, m.method, ua.NewNumericNodeID(0, m.inst), h)
			}
			// They act on the ShelvingState, whose rights and those of its
			// Method decide as well.
			own := callTarget{c.shelvingID, m.method.NodeID(0)}
			c.srv.alarms.mu.Lock()
			for _, key := range []string{methodKey(c.shelvingID, ua.NewNumericNodeID(0, m.inst)),
				methodKey(c.id, ua.NewNumericNodeID(0, m.inst)), methodKey(c.id, m.method.NodeID(0))} {
				c.srv.alarms.callTargets[key] = own
			}
			c.srv.alarms.mu.Unlock()
		}
	}
}

// serve gives the condition the Method of the contract m, a declaration of
// namespace 0, with the handler h.
func (c *Condition) serve(m *uamethod.Method, h MethodHandler) {
	if on := c.srv.Node(c.id); on != nil {
		c.srv.addMethodRef(on, m.ID)
	}
	c.handle(c.id, m, m.NodeID(0), h)
}

// handle registers the handler h of the Method method, with the contract m,
// of the Object obj, until the condition is removed.
func (c *Condition) handle(obj *ua.NodeID, m *uamethod.Method, method *ua.NodeID, h MethodHandler) {
	h = commentLimited(h)
	c.srv.RegisterSerialMethod(obj, method, c.audited(m, h))
	if len(m.Events) > 0 {
		c.srv.AuditRefusedCalls(obj, method, func(ctx context.Context, _, methodID *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
			c.auditCall(ctx, m, methodID, args, nil, sc)
		})
	}
	c.methods = append(c.methods, [2]*ua.NodeID{obj, method})
}

// maxCommentBytes bounds the Comment of a Method, the LocaleId included: the
// condition keeps it, and each event of the condition has it. It is a limit of
// this library.
const maxCommentBytes = 64 << 10

// commentLimited is h for calls whose Comment is not longer than
// maxCommentBytes.
func commentLimited(h MethodHandler) MethodHandler {
	return func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		results := make([]ua.StatusCode, len(args))
		refuse := false
		for i, a := range args {
			if t := a.LocalizedText(); t != nil && len(t.Text)+len(t.Locale) > maxCommentBytes {
				results[i], refuse = ua.StatusBadOutOfRange, true
			}
		}
		if refuse {
			return nil, InvalidArguments(ctx, results)
		}
		return h(ctx, object, method, args)
	}
}

// eventArguments are the arguments of Acknowledge, Confirm and AddComment.
type eventArguments struct {
	EventID []byte
	Comment *ua.LocalizedText
}

// eventArgs returns the arguments of m: Acknowledge, Confirm or AddComment.
func eventArgs[T uamethod.AcknowledgeableConditionTypeAcknowledgeInput |
	uamethod.AcknowledgeableConditionTypeConfirmInput |
	uamethod.ConditionTypeAddCommentInput, P contractInput[T]](ctx context.Context, m *uamethod.Method, args []*ua.Variant) (eventArguments, ua.StatusCode) {
	in, sc := unpackArguments[T, P](ctx, m, args)
	if sc != ua.StatusOK {
		return eventArguments{}, sc
	}
	return eventArguments(*in), ua.StatusOK
}

// args returns the arguments of the method a.
func (a conditionAction) args(ctx context.Context, args []*ua.Variant) (eventArguments, ua.StatusCode) {
	switch a {
	case actionAcknowledge:
		return eventArgs[uamethod.AcknowledgeableConditionTypeAcknowledgeInput](ctx, uamethod.AcknowledgeableConditionTypeAcknowledge, args)
	case actionConfirm:
		return eventArgs[uamethod.AcknowledgeableConditionTypeConfirmInput](ctx, uamethod.AcknowledgeableConditionTypeConfirm, args)
	case actionAddComment:
	}
	return eventArgs[uamethod.ConditionTypeAddCommentInput](ctx, uamethod.ConditionTypeAddComment, args)
}

// isNullText reports a NULL Comment: "both locale and text are empty" (Part
// 9 §5.5.6).
func isNullText(t *ua.LocalizedText) bool {
	return t == nil || t.Text == "" && t.Locale == ""
}

// commentDecoder returns the Comment, the only argument of a method.
type commentDecoder func(ctx context.Context, args []*ua.Variant) (*ua.LocalizedText, ua.StatusCode)

// commentArguments are the arguments of a method whose only argument is a
// Comment.
type commentArguments struct{ Comment *ua.LocalizedText }

// commentArgs is the commentDecoder of the method m with the Input T.
func commentArgs[T uamethod.AlarmConditionTypeSuppress2Input |
	uamethod.AlarmConditionTypeUnsuppress2Input |
	uamethod.AlarmConditionTypeRemoveFromService2Input |
	uamethod.AlarmConditionTypePlaceInService2Input |
	uamethod.AlarmConditionTypeReset2Input |
	uamethod.ShelvedStateMachineTypeUnshelve2Input |
	uamethod.ShelvedStateMachineTypeOneShotShelve2Input, P contractInput[T]](m *uamethod.Method) commentDecoder {
	return func(ctx context.Context, args []*ua.Variant) (*ua.LocalizedText, ua.StatusCode) {
		in, sc := unpackArguments[T, P](ctx, m, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		return commentArguments(*in).Comment, ua.StatusOK
	}
}

// shelveArguments are the arguments of the ShelvedStateMachine methods: the
// ShelvingTime (in ms) of TimedShelve, the Comment of the *2 variants, nil
// for the others.
type shelveArguments struct {
	ShelvingTime float64
	Comment      *ua.LocalizedText
}

// shelveDecoder returns the arguments of a ShelvedStateMachine method.
type shelveDecoder func(ctx context.Context, args []*ua.Variant) (shelveArguments, ua.StatusCode)

// noShelveArgs is the shelveDecoder of Unshelve and OneShotShelve.
func noShelveArgs(context.Context, []*ua.Variant) (shelveArguments, ua.StatusCode) {
	return shelveArguments{}, ua.StatusOK
}

// shelve2Args is the shelveDecoder of m: Unshelve2 or OneShotShelve2.
func shelve2Args[T uamethod.ShelvedStateMachineTypeUnshelve2Input |
	uamethod.ShelvedStateMachineTypeOneShotShelve2Input, P contractInput[T]](m *uamethod.Method) shelveDecoder {
	comment := commentArgs[T, P](m)
	return func(ctx context.Context, args []*ua.Variant) (shelveArguments, ua.StatusCode) {
		c, sc := comment(ctx, args)
		return shelveArguments{Comment: c}, sc
	}
}

// timedShelveArgs is the shelveDecoder of TimedShelve.
func timedShelveArgs(ctx context.Context, args []*ua.Variant) (shelveArguments, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ShelvedStateMachineTypeTimedShelveInput](ctx, uamethod.ShelvedStateMachineTypeTimedShelve, args)
	if sc != ua.StatusOK {
		return shelveArguments{}, sc
	}
	return shelveArguments{ShelvingTime: in.ShelvingTime}, ua.StatusOK
}

// timedShelve2Args is the shelveDecoder of TimedShelve2.
func timedShelve2Args(ctx context.Context, args []*ua.Variant) (shelveArguments, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ShelvedStateMachineTypeTimedShelve2Input](ctx, uamethod.ShelvedStateMachineTypeTimedShelve2, args)
	if sc != ua.StatusOK {
		return shelveArguments{}, sc
	}
	return shelveArguments(*in), ua.StatusOK
}

// checkActionLocked checks a method that refers to an event of the
// condition or of one of its branches against the state of that one, which
// it returns. mu must be held.
func (c *Condition) checkActionLocked(a conditionAction, eventID []byte) (*conditionState, ua.StatusCode) {
	switch {
	case c.st.removed:
		return nil, ua.StatusBadNodeIDUnknown
	case !c.st.enabled:
		return nil, ua.StatusBadConditionDisabled
	}
	st := c.stateOfEventLocked(eventID)
	switch {
	case st == nil:
		return nil, ua.StatusBadEventIDUnknown
	case a == actionAcknowledge && st.acked:
		return nil, ua.StatusBadConditionBranchAlreadyAcked
	case a == actionConfirm && st.confirmed:
		return nil, ua.StatusBadConditionBranchAlreadyConfirmed
	}
	return st, ua.StatusOK
}

// actionMethod implements Acknowledge, Confirm and AddComment. The EventId
// must be one of the recent events of the condition (Bad_EventIdUnknown). A
// NULL Comment, "both locale and text are empty", leaves the Comment
// unchanged (Part 9 §5.7.3, §5.7.4); for AddComment "an error
// (Bad_InvalidArgument) shall be returned" (§5.5.6).
func (c *Condition) actionMethod(a conditionAction) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := a.args(ctx, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		eventID, comment := in.EventID, in.Comment
		c.mu.RLock()
		st, sc := c.checkActionLocked(a, eventID)
		var branch *ua.NodeID
		if st != nil {
			branch = st.branchID
		}
		c.mu.RUnlock()
		if sc != ua.StatusOK {
			return nil, sc
		}
		if a == actionAddComment && isNullText(comment) {
			return nil, InvalidArguments(ctx, []ua.StatusCode{ua.StatusOK, ua.StatusBadOutOfRange})
		}
		hook := c.cfg.OnAddComment
		switch a {
		case actionAcknowledge:
			hook = c.cfg.OnAcknowledge
		case actionConfirm:
			hook = c.cfg.OnConfirm
		case actionAddComment:
		}
		if hook != nil {
			if branch != nil {
				ctx = context.WithValue(ctx, branchCtxKey{}, branch)
			}
			if sc := hook(ctx, c, comment); sc != ua.StatusOK {
				return nil, sc
			}
		}
		user := clientUserID(ctx)

		c.emitMu.Lock()
		defer c.emitMu.Unlock()
		c.mu.Lock()
		// The state may have changed while the hook ran.
		st, sc = c.checkActionLocked(a, eventID)
		if sc != ua.StatusOK {
			c.mu.Unlock()
			return nil, sc
		}
		now := c.srv.now()
		st.applyComment(comment, user, now)
		retained := c.retainLocked()
		switch a {
		case actionAcknowledge:
			c.setAckedLocked(st, true, now)
		case actionConfirm:
			st.confirmed, st.confirmedTime = true, now
		case actionAddComment:
		}
		var evs []*BaseEvent
		if st.branchID != nil && !c.retainOfLocked(st) {
			// A branch that needs nothing more ends (Part 9 §5.5.2).
			evs = c.endBranchLocked(st, retained)
		} else {
			evs = append(evs, c.newEventOfLocked(st))
		}
		c.mu.Unlock()
		for _, ev := range evs {
			c.deliver(ev)
		}
		c.notifyChanges()
		return nil, ua.StatusOK
	}
}

// enableMethod implements Enable and Disable (Part 9 §5.5.4, §5.5.5).
func (c *Condition) enableMethod(enable bool) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		c.mu.RLock()
		sc := c.enableCheckLocked(enable)
		c.mu.RUnlock()
		if sc != ua.StatusOK {
			return nil, sc
		}
		if c.cfg.OnEnable != nil {
			if sc := c.cfg.OnEnable(ctx, c, enable); sc != ua.StatusOK {
				return nil, sc
			}
		}
		return nil, c.setEnabled(enable)
	}
}

// checkShelveLocked checks a transition of the ShelvedStateMachine
// (Part 9 §5.8.10.1). mu must be held.
func (c *Condition) checkShelveLocked(to ShelvingState, d time.Duration) ua.StatusCode {
	st := &c.st
	switch {
	case st.removed:
		return ua.StatusBadNodeIDUnknown
	case !st.enabled:
		return ua.StatusBadConditionDisabled
	case to == Unshelved && st.shelving == Unshelved:
		return ua.StatusBadConditionNotShelved
	case to != Unshelved && st.shelving == to:
		return ua.StatusBadConditionAlreadyShelved
	case to == TimedShelved && (d <= 0 || (c.cfg.MaxTimeShelved > 0 && d > c.cfg.MaxTimeShelved)):
		return ua.StatusBadShelvingTimeOutOfRange
	}
	return ua.StatusOK
}

// shelveMethod implements Unshelve, OneShotShelve and TimedShelve and their
// *2 variants (Part 9 §5.8.17.2 - §5.8.17.7), whose arguments decode returns.
func (c *Condition) shelveMethod(to ShelvingState, decode shelveDecoder) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := decode(ctx, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		var d time.Duration
		if ms := in.ShelvingTime; to == TimedShelved {
			if math.IsNaN(ms) || ms <= 0 || ms > float64(math.MaxInt64/int64(time.Millisecond)) {
				return nil, ua.StatusBadShelvingTimeOutOfRange
			}
			d = time.Duration(ms * float64(time.Millisecond))
		}
		c.mu.RLock()
		sc = c.checkShelveLocked(to, d)
		c.mu.RUnlock()
		if sc != ua.StatusOK {
			return nil, sc
		}
		if c.cfg.OnShelve != nil {
			if sc := c.cfg.OnShelve(ctx, c, to, d); sc != ua.StatusOK {
				return nil, sc
			}
		}
		c.emitMu.Lock()
		defer c.emitMu.Unlock()
		c.mu.Lock()
		if sc := c.checkShelveLocked(to, d); sc != ua.StatusOK {
			c.mu.Unlock()
			return nil, sc
		}
		now := c.srv.now()
		c.st.applyComment(in.Comment, clientUserID(ctx), now)
		c.setShelvingLocked(to, d, now)
		ev := c.newEventLocked()
		c.mu.Unlock()
		c.deliver(ev)
		c.notifyChanges()
		return nil, ua.StatusOK
	}
}

// --- ConditionRefresh ---------------------------------------------------------

func (s *Server) conditionRefreshMethod(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ConditionTypeConditionRefreshInput](ctx, uamethod.ConditionTypeConditionRefresh, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return nil, s.conditionRefresh(ctx, in.SubscriptionID, 0, false)
}

func (s *Server) conditionRefresh2Method(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.ConditionTypeConditionRefresh2Input](ctx, uamethod.ConditionTypeConditionRefresh2, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	return nil, s.conditionRefresh(ctx, in.SubscriptionID, in.MonitoredItemID, true)
}

// refreshTarget is an event item a ConditionRefresh reports to.
type refreshTarget struct {
	item *MonitoredItem
	node *ua.NodeID
}

// refreshCondition is a condition of a ConditionRefresh with its notifiers.
type refreshCondition struct {
	*Condition
	targets []*ua.NodeID
}

// conditionRefresh implements ConditionRefresh (Part 9 §5.5.7) and, with
// one, ConditionRefresh2 (§5.5.8) for the event item itemID: every event
// item of the subscription that is not disabled gets a RefreshStartEvent, the
// current event of every retained condition its notifier reports, and a
// RefreshEndEvent. The refresh events pass the WhereClause unfiltered, and
// "Each of the Event copies shall contain the same EventId" (§5.5.7); the
// condition events are filtered as usual. The events keep the EventId of the
// condition's latest event, so a client can acknowledge with it.
//
// The subscription of another session is Bad_UserAccessDenied ("The Method
// was not called in the context of the Session that owns the Subscription",
// Tables 19 and 22), a subscription without event items Bad_NothingToDo
// (Table 19).
//
// The filters of the items are evaluated without the lock of the request.
func (s *Server) conditionRefresh(ctx context.Context, subID, itemID uint32, one bool) ua.StatusCode {
	if s.monitoredItems() == nil || s.SubscriptionService == nil {
		return ua.StatusBadSubscriptionIDInvalid
	}
	s.SubscriptionService.Mu.Lock()
	sub := s.SubscriptionService.Subs[subID]
	s.SubscriptionService.Mu.Unlock()
	if sub == nil {
		return ua.StatusBadSubscriptionIDInvalid
	}
	caller, _ := callerOf(ctx)
	if sess, _ := sub.sessionChannel(); sess == nil || caller == nil || !sess.ID.Equal(caller.SessionID) {
		return ua.StatusBadUserAccessDenied
	}

	var targets []refreshTarget
	found := false
	s.MonitoredItemService.Mu.Lock()
	for _, it := range s.MonitoredItemService.Subs[subID] {
		if it == nil || !it.isEvent {
			continue
		}
		if one {
			if it.ID != itemID {
				continue
			}
		}
		found = true
		if it.Mode == ua.MonitoringModeDisabled || it.Req == nil || it.Req.ItemToMonitor == nil {
			continue
		}
		targets = append(targets, refreshTarget{item: it, node: it.Req.ItemToMonitor.NodeID})
	}
	s.MonitoredItemService.Mu.Unlock()
	switch {
	case !found && one:
		return ua.StatusBadMonitoredItemIDInvalid
	case !found:
		return ua.StatusBadNothingToDo
	}

	s.alarms.mu.Lock()
	if s.alarms.refreshing[subID] {
		s.alarms.mu.Unlock()
		return ua.StatusBadRefreshInProgress
	}
	s.alarms.refreshing[subID] = true
	s.alarms.mu.Unlock()
	defer func() {
		s.alarms.mu.Lock()
		delete(s.alarms.refreshing, subID)
		s.alarms.mu.Unlock()
	}()

	outside(ctx, func(context.Context) { s.refresh(targets) })
	return ua.StatusOK
}

// refresh delivers the events of a ConditionRefresh to targets.
func (s *Server) refresh(targets []refreshTarget) {
	var conds []refreshCondition
	for _, c := range s.alarms.list() {
		conds = append(conds, refreshCondition{c, c.targets()})
	}
	start := s.refreshEvent(id.RefreshStartEventType, "ConditionRefresh start")
	s.refreshItems(targets, start, true)
	for _, c := range conds {
		var items []refreshTarget
		for _, t := range targets {
			if slices.ContainsFunc(c.targets, t.node.Equal) {
				items = append(items, t)
			}
		}
		s.refreshFrom(c.Condition, items)
	}
	s.refreshItems(targets, s.refreshEvent(id.RefreshEndEventType, "ConditionRefresh end"), true)
}

// refreshFrom delivers the retained states of the condition and then of its
// branches (Part 9 §5.5.7) to items.
func (s *Server) refreshFrom(c *Condition, items []refreshTarget) {
	c.emitMu.Lock()
	defer c.emitMu.Unlock()
	for _, ev := range c.retainedEvents() {
		s.refreshItems(items, ev, false)
	}
}

// refreshItems commits the event ev of a ConditionRefresh for items to the
// journal, in order with the events of the conditions (refreshFrom holds
// emitMu of the condition).
func (s *Server) refreshItems(items []refreshTarget, ev *BaseEvent, bypassWhere bool) {
	if len(items) == 0 {
		return
	}
	s.modelJournal().commitEvent(&eventRecord{items: items, event: ev, bypassWhere: bypassWhere})
}

// retainedEvents returns the events of the condition and of its branches that
// a ConditionRefresh reports.
func (c *Condition) retainedEvents() []*BaseEvent {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.st.removed {
		return nil
	}
	var evs []*BaseEvent
	if c.retainLocked() {
		evs = append(evs, c.eventLocked())
	}
	for _, b := range c.branches {
		if c.retainOfLocked(b) {
			evs = append(evs, c.eventOfLocked(b))
		}
	}
	return evs
}

// refreshEvent is a RefreshStartEvent or RefreshEndEvent (Part 9 §5.11.2,
// §5.11.3) of the Server object.
func (s *Server) refreshEvent(typ uint32, msg string) *BaseEvent {
	return &BaseEvent{
		EventID:    newEventID(),
		EventType:  ua.NewNumericNodeID(0, typ),
		SourceNode: ua.NewNumericNodeID(0, id.Server),
		SourceName: "Server",
		Time:       s.now(),
		Message:    ua.NewLocalizedTextWithLocale(msg, "en"),
		Severity:   100,
	}
}
