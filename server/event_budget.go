// SPDX-License-Identifier: MIT

package server

import (
	"reflect"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The budgets of the event queues, by default: the queues of the items of a
// subscription, and of a session, hold at most as much together, a large field
// counting as one per eventWeightBytes of it. A queue that has no room overflows
// as one that is full does. They are limits of this library, and the data items
// take from them too (value_budget.go). WithMaxQueuedPerSession sets that of a
// session. Each item may have the EventQueueOverflowEvent beyond them, and the
// queues of a durable subscription are larger as DurableSubscriptions.MaxQueueSize
// is.
const (
	maxSubscriptionEventFields = 2 * maxQueuedEventFields
	maxSessionEventFields      = 4 * maxQueuedEventFields
	eventWeightBytes           = 64
)

// eventWeight is what the event ef takes of the budgets.
func eventWeight(ef *ua.EventFieldList) int64 {
	n := int64(len(ef.EventFields))
	for _, f := range ef.EventFields {
		n += int64(variantSize(f) / eventWeightBytes)
	}
	return n
}

// chargeLocked takes n of the budgets, or gives -n back. s.evMu must be held.
func (s *Subscription) chargeLocked(n int64) {
	s.evWeight += n
	s.poolCharge(n * poolBytesPerField)
	if s.evAccount != nil {
		s.evAccount.Add(n)
	}
}

// accountLocked makes sess the session whose budget the subscription takes
// from: it may have been transferred. s.evMu must be held.
func (s *Subscription) accountLocked(sess *session) {
	var account *atomic.Int64
	if sess != nil {
		account = &sess.eventWeight
	}
	if account == s.evAccount {
		return
	}
	w := s.evWeight
	s.chargeLocked(-w)
	s.evAccount = account
	s.chargeLocked(w)
}

// hasRoomLocked reports whether the budgets have w left, that of the server
// (WithMaxQueuedBytes) included. s.evMu must be held.
func (s *Subscription) hasRoomLocked(w int64) bool {
	limit := int64(maxSessionEventFields)
	if s.srv != nil && s.srv.srv != nil {
		cfg := s.srv.srv.cfg
		limit = cfg.queueBudget()
		if s.durable.Load() {
			limit *= max(1, int64(cfg.durable.maxQueueSize()/maxEventQueueSize))
		}
	}
	return s.evWeight+w <= limit/2 && (s.evAccount == nil || s.evAccount.Load()+w <= limit) &&
		s.poolFits(w*poolBytesPerField)
}

// removeLocked removes the n events at i from the queue of item. Sub.evMu must
// be held.
func (item *MonitoredItem) removeLocked(i, n int) {
	for _, e := range item.events[i : i+n] {
		item.Sub.chargeLocked(-e.weight)
	}
	rest := append(item.events[:i:i], item.events[i+n:]...)
	clear(item.events[len(rest):])
	item.events = rest
}

// variantSize is about how many bytes v has in the binary encoding.
func variantSize(v *ua.Variant) int {
	if v == nil {
		return 1
	}
	return 1 + valueSize(v.Value(), 0)
}

// valueSize is about how many bytes v, at depth in a value, has in the binary
// encoding.
func valueSize(v any, depth int) int {
	switch x := v.(type) {
	case nil:
		return 0
	case float64, int64, uint64:
		return 8
	case float32, int32, uint32:
		return 4
	case string:
		return 4 + len(x)
	case []byte:
		return 4 + len(x)
	case *ua.LocalizedText:
		if x == nil {
			return 1
		}
		return 9 + len(x.Locale) + len(x.Text)
	case time.Time:
		return 8
	case *ua.Variant:
		if depth < maxValueDepth {
			return 1 + valueSize(x.Value(), depth+1)
		}
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.Kind() == reflect.String:
		return 4 + rv.Len()
	case rv.CanInt() || rv.CanUint() || rv.CanFloat() || rv.Kind() == reflect.Bool:
		return int(rv.Type().Size())
	case rv.Kind() == reflect.Slice && depth < maxValueDepth:
		if t := rv.Type().Elem(); t.Kind() <= reflect.Float64 { // of a fixed size
			return 4 + rv.Len()*int(t.Size())
		}
		n := 4
		for i := range rv.Len() {
			n += valueSize(rv.Index(i).Interface(), depth+1)
		}
		return n
	case rv.Kind() == reflect.Pointer && rv.IsNil():
		return 1
	}
	b, err := ua.Encode(v)
	if err != nil {
		return 0 // the message it goes into tells so
	}
	return len(b)
}

// maxFilterStepsPerEvent is how many steps the WhereClauses and SelectClauses
// of the event items of one session may take for one event: those of
// maxFilterSteps, one for each field and those of the values that an IndexRange
// applies to. An item that is left without has an EventQueueOverflowEvent for
// the event. The limit is one of this server.
const maxFilterStepsPerEvent = 1 << 21

// filterBudget has the steps left of the sessions for one event.
type filterBudget struct {
	left map[*session]*int
}

// of returns the steps left of sess, which take less.
func (b *filterBudget) of(sess *session) *int {
	left, ok := b.left[sess]
	if !ok {
		left = new(int)
		*left = maxFilterStepsPerEvent
		if b.left == nil {
			b.left = make(map[*session]*int)
		}
		b.left[sess] = left
	}
	return left
}

// passes evaluates where for event with the steps left, and reports whether the
// event passes it, and whether there were enough of them.
func (s *Server) passes(event eventView, where *ua.ContentFilter, like *likePatterns, left *int) (pass, ok bool) {
	ev := newFilterEvaluator(s, where)
	ev.event, ev.like = event, like
	// What is left may be less than an evaluation may take.
	start := maxFilterSteps - min(*left, maxFilterSteps)
	ev.steps = start
	v, _ := ev.evalElement(0)
	*left -= min(ev.steps, maxFilterSteps) - start
	return variantTVL(v) == tvlTrue, start == 0 || ev.steps <= maxFilterSteps
}

// selectWithin is selectEventFields with the steps left; false if there were
// not enough of them.
func (s *Server) selectWithin(event eventView, clauses []*ua.SimpleAttributeOperand, left *int) ([]*ua.Variant, bool) {
	steps := len(clauses)
	for _, c := range clauses {
		if c != nil && c.IndexRange != "" && steps <= *left {
			steps += variantSize(event.eventField(c))
		}
	}
	if steps > *left {
		*left = 0
		return nil, false
	}
	*left -= steps
	return s.selectEventFields(event, clauses), true
}
