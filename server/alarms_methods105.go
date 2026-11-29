// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// The methods of Part 9 1.05: Suppress, Unsuppress, RemoveFromService,
// PlaceInService, Silence and Reset of AlarmConditionType with their *2
// variants that take a Comment (Part 9 §5.8, AlarmConditionType), Respond and Respond2 of
// DialogConditionType (§5.6.3, §5.6.4) and GetGroupMemberships (§5.8).

// alarmOp is a method that changes an optional state of an alarm.
type alarmOp int

const (
	opSuppress alarmOp = iota
	opUnsuppress
	opRemoveFromService
	opPlaceInService
	opSilence
	opReset
)

// applyComment sets the Comment of the condition or the branch to a
// non-empty comment of a method (Part 9: a NULL Comment leaves it unchanged)
// and the ClientUserId to user, "the identity of the user who inserted the
// most recent Comment" (§5.5.2).
func (st *conditionState) applyComment(comment *ua.LocalizedText, user string, now time.Time) {
	if !isNullText(comment) {
		st.comment, st.commentTime, st.clientUserID = comment, now, user
	}
}

// checkAlarmOpLocked checks a method of an optional alarm state against the
// state; it returns false for a call that changes nothing (the alarm is
// already in the requested state: the call is accepted and ignored). mu must
// be held.
func (c *Condition) checkAlarmOpLocked(op alarmOp) (bool, ua.StatusCode) {
	st := &c.st
	switch {
	case st.removed:
		return false, ua.StatusBadNodeIDUnknown
	case !st.enabled:
		return false, ua.StatusBadConditionDisabled
	}
	switch op {
	case opSuppress:
		return !st.suppressed, ua.StatusOK
	case opUnsuppress:
		return st.suppressed, ua.StatusOK
	case opRemoveFromService:
		return !st.outOfService, ua.StatusOK
	case opPlaceInService:
		return st.outOfService, ua.StatusOK
	case opSilence:
		return !st.silenced, ua.StatusOK
	case opReset:
		// Bad_InvalidState: "The Alarm instance was not latched or is still
		// active or still requires acknowledgement / confirmation" (Part 9
		// §5.8.5, Table 44).
		if !st.latched || st.active || !st.acked || !st.confirmed {
			return false, ua.StatusBadInvalidState
		}
		return true, ua.StatusOK
	}
	return false, ua.StatusBadMethodInvalid
}

// alarmHook calls the hook of the application for op.
func (c *Condition) alarmHook(ctx context.Context, op alarmOp, comment *ua.LocalizedText) ua.StatusCode {
	cfg := &c.cfg
	switch op {
	case opSuppress, opUnsuppress:
		if cfg.OnSuppress != nil {
			return cfg.OnSuppress(ctx, c, op == opSuppress, comment)
		}
	case opRemoveFromService, opPlaceInService:
		if cfg.OnService != nil {
			return cfg.OnService(ctx, c, op == opPlaceInService, comment)
		}
	case opSilence:
		if cfg.OnSilence != nil {
			return cfg.OnSilence(ctx, c)
		}
	case opReset:
		if cfg.OnReset != nil {
			return cfg.OnReset(ctx, c, comment)
		}
	}
	return ua.StatusOK
}

// alarmMethod implements Suppress, Unsuppress, RemoveFromService,
// PlaceInService, Silence and Reset, and with a decode for the Comment their
// *2 variants. A call for the state the alarm is in is accepted and changes
// nothing (Part 9: "the command is ignored"); Reset of an alarm that cannot
// be reset is Bad_InvalidState.
func (c *Condition) alarmMethod(op alarmOp, decode commentDecoder) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		var comment *ua.LocalizedText
		if decode != nil {
			var sc ua.StatusCode
			if comment, sc = decode(ctx, args); sc != ua.StatusOK {
				return nil, sc
			}
		}
		c.mu.RLock()
		change, sc := c.checkAlarmOpLocked(op)
		c.mu.RUnlock()
		if sc != ua.StatusOK || !change {
			return nil, sc
		}
		if sc := c.alarmHook(ctx, op, comment); sc != ua.StatusOK {
			return nil, sc
		}
		user := clientUserID(ctx)

		c.emitMu.Lock()
		defer c.emitMu.Unlock()
		c.mu.Lock()
		change, sc = c.checkAlarmOpLocked(op)
		if sc != ua.StatusOK || !change {
			c.mu.Unlock()
			return nil, sc
		}
		now := c.srv.now()
		st := &c.st
		switch op {
		case opSuppress, opUnsuppress:
			st.suppressed, st.suppressedTime = op == opSuppress, now
		case opRemoveFromService, opPlaceInService:
			st.outOfService, st.outOfServiceTime = op == opRemoveFromService, now
		case opSilence:
			st.silenced, st.silenceTime = true, now
		case opReset:
			st.latched, st.latchedTime = false, now
		}
		st.applyComment(comment, user, now)
		ev := c.newEventLocked()
		c.mu.Unlock()
		c.deliver(ev)
		c.notifyChanges()
		return nil, ua.StatusOK
	}
}

// checkRespondLocked checks a Respond call. mu must be held.
func (c *Condition) checkRespondLocked(selected int32) ua.StatusCode {
	st := &c.st
	switch {
	case st.removed:
		return ua.StatusBadNodeIDUnknown
	case !st.enabled:
		return ua.StatusBadConditionDisabled
	case !st.dialogActive:
		return ua.StatusBadDialogNotActive
	case selected < 0 || int(selected) >= len(c.dialog.options):
		return ua.StatusBadDialogResponseInvalid
	}
	return ua.StatusOK
}

// respondArguments are the arguments of Respond and Respond2, whose Comment
// is nil for Respond.
type respondArguments struct {
	SelectedResponse int32
	Comment          *ua.LocalizedText
}

// respondDecoder returns the arguments of Respond or Respond2.
type respondDecoder func(ctx context.Context, args []*ua.Variant) (respondArguments, ua.StatusCode)

// respondArgs is the respondDecoder of Respond.
func respondArgs(ctx context.Context, args []*ua.Variant) (respondArguments, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.DialogConditionTypeRespondInput](ctx, uamethod.DialogConditionTypeRespond, args)
	if sc != ua.StatusOK {
		return respondArguments{}, sc
	}
	return respondArguments{SelectedResponse: in.SelectedResponse}, ua.StatusOK
}

// respond2Args is the respondDecoder of Respond2.
func respond2Args(ctx context.Context, args []*ua.Variant) (respondArguments, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.DialogConditionTypeRespond2Input](ctx, uamethod.DialogConditionTypeRespond2, args)
	if sc != ua.StatusOK {
		return respondArguments{}, sc
	}
	return respondArguments(*in), ua.StatusOK
}

// respondMethod implements Respond and Respond2 (Part 9 §5.6.3, §5.6.4),
// whose arguments decode returns: the response sets LastResponse and ends
// the dialog.
func (c *Condition) respondMethod(decode respondDecoder) MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		in, sc := decode(ctx, args)
		if sc != ua.StatusOK {
			return nil, sc
		}
		selected, comment := in.SelectedResponse, in.Comment
		c.mu.RLock()
		sc = c.checkRespondLocked(selected)
		c.mu.RUnlock()
		if sc != ua.StatusOK {
			return nil, sc
		}
		if c.cfg.OnRespond != nil {
			if sc := c.cfg.OnRespond(ctx, c, selected, comment); sc != ua.StatusOK {
				return nil, sc
			}
		}
		user := clientUserID(ctx)

		c.emitMu.Lock()
		defer c.emitMu.Unlock()
		c.mu.Lock()
		if sc := c.checkRespondLocked(selected); sc != ua.StatusOK {
			c.mu.Unlock()
			return nil, sc
		}
		now := c.srv.now()
		st := &c.st
		st.lastResponse = selected
		st.dialogActive, st.dialogTime = false, now
		st.applyComment(comment, user, now)
		ev := c.newEventLocked()
		c.mu.Unlock()
		c.deliver(ev)
		c.notifyChanges()
		return nil, ua.StatusOK
	}
}

// groupMembershipsMethod implements GetGroupMemberships (Part 9 §5.8.16):
// the AlarmGroups the alarm is a member of.
func (c *Condition) groupMembershipsMethod(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	c.mu.RLock()
	removed := c.st.removed
	c.mu.RUnlock()
	if removed {
		return nil, ua.StatusBadNodeIDUnknown
	}
	groups := c.srv.groupsOf(c)
	if groups == nil {
		groups = []*ua.NodeID{}
	}
	return (&uamethod.AlarmConditionTypeGetGroupMembershipsOutput{Groups: groups}).Pack(), ua.StatusOK
}

// ShowDialog activates a dialog with the given prompt (Part 9 §5.6): the
// dialog is retained until a client responds or [Condition.CloseDialog]
// withdraws it.
func (c *Condition) ShowDialog(prompt string) error {
	active := true
	return c.Update(ConditionUpdate{DialogActive: &active, Prompt: &prompt})
}

// CloseDialog withdraws an active dialog without a response.
func (c *Condition) CloseDialog() error {
	active := false
	return c.Update(ConditionUpdate{DialogActive: &active})
}
