// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"iter"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/ua"
)

// DefaultWatchInterval is the interval of [Client.WatchValues] when it is
// given none.
const DefaultWatchInterval = time.Second

// minWatchReadInterval is the shortest pause between two Read requests of
// WatchValues.
const minWatchReadInterval = 10 * time.Millisecond

// ValueChange is a value [Client.WatchValues] reports.
type ValueChange struct {
	// Index is the index of the node in the nodeIDs of WatchValues.
	Index int
	// NodeID is the node.
	NodeID *ua.NodeID
	// Value is the value, or the status of a node that cannot be read or
	// monitored.
	Value *ua.DataValue
	// Read tells that the value comes from the Read service, because the
	// server does not support Subscriptions.
	Read bool
}

// WatchValues reports the Value attributes of nodeIDs and their changes: with
// a Subscription, and from a server that does not support Subscriptions with
// the Read service alone. That is the ConformanceUnit Subscription Client
// Fallback of OPC 10000-7, "The Client shall interoperate with Servers that
// do not support Subscriptions by only using Read Service".
//
// It creates a Subscription and a MonitoredItem for each node, with interval
// as the publishing and the sampling interval. When the server answers
// CreateSubscription or CreateMonitoredItems with Bad_ServiceUnsupported
// ("The Server does not support the requested service", Part 4 §7.38.2),
// Bad_NotImplemented or Bad_NotSupported, WatchValues reads the values
// instead, with maxAge 0 (Part 4 §5.11.2.2), and again interval after the
// Read before has ended. It yields the first value of each node, and then a
// value whose status or value differs from the one before, as a Subscription
// does (DataChangeTrigger STATUS_VALUE, Part 4 §7.10). No other error makes
// it read: Bad_TooManySubscriptions comes from a server that supports
// Subscriptions and has no room for another one.
//
// Read gives the value at the time of the Read: a change that is undone
// before the next one is not reported, where a Subscription queues the last
// 10 samples of a node. Events cannot be read and are not covered.
//
// A Read that fails, a StatusChangeNotification and an error of the
// Subscription are yielded as errors, and the watch goes on; break out of the
// loop to end it. It ends by itself, with a last error, when the Subscription
// cannot be created for another reason, when ctx is done (ctx.Err()) and when
// the client is closed (Bad_ConnectionClosed). It deletes the Subscription
// when it ends, also when ctx is done, within the [RequestTimeout].
//
// The values are read by the loop that ranges over the result, in its
// goroutine: nothing runs in the background, and nothing is read while the
// body of the loop runs. With a Subscription the body must not block for long
// either: the notifications wait in a queue of 256, and those of every
// Subscription of the client wait while it is full.
//
// An interval of 0 or less is [DefaultWatchInterval]; the shortest interval
// between two Read requests is 10 ms. Which service is used is decided once,
// at the start: when the client reconnects to a server that no longer
// supports Subscriptions, Read does not take over.
func (c *Client) WatchValues(ctx context.Context, interval time.Duration, nodeIDs ...*ua.NodeID) iter.Seq2[ValueChange, error] {
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	nodeIDs = slices.Clone(nodeIDs)
	return func(yield func(ValueChange, error) bool) {
		if len(nodeIDs) == 0 {
			yield(ValueChange{}, ua.StatusBadNothingToDo)
			return
		}
		w := &valueWatch{c: c, nodeIDs: nodeIDs, interval: interval, yield: yield}
		// watch is done when ctx is and when the client is closed.
		watch, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(c.mctx, cancel)()

		err := w.subscribe(watch)
		if subscriptionsUnsupported(err) {
			c.cfg.logger.Info("watch: no Subscriptions in this server, reading the values", "error", err)
			err = w.read(watch)
		}
		switch {
		case w.stopped:
			return
		case ctx.Err() != nil:
			err = ctx.Err()
		case c.mctx.Err() != nil:
			err = ua.StatusBadConnectionClosed
		}
		yield(ValueChange{}, err)
	}
}

// subscriptionsUnsupported tells whether err is the answer of a server that
// does not support Subscriptions.
func subscriptionsUnsupported(err error) bool {
	return errors.Is(err, ua.StatusBadServiceUnsupported) ||
		errors.Is(err, ua.StatusBadNotImplemented) ||
		errors.Is(err, ua.StatusBadNotSupported)
}

// valueWatch is one iteration of WatchValues.
type valueWatch struct {
	c        *Client
	nodeIDs  []*ua.NodeID
	interval time.Duration
	yield    func(ValueChange, error) bool
	stopped  bool // the consumer stopped
}

// report yields a value of the node with index i, and tells whether the
// consumer goes on.
func (w *valueWatch) report(i int, dv *ua.DataValue, read bool) bool {
	w.stopped = !w.yield(ValueChange{Index: i, NodeID: w.nodeIDs[i], Value: dv, Read: read}, nil)
	return !w.stopped
}

// reportError yields err, and tells whether the consumer goes on.
func (w *valueWatch) reportError(err error) bool {
	w.stopped = !w.yield(ValueChange{}, err)
	return !w.stopped
}

// subscribe reports the values with a Subscription until ctx is done or the
// consumer stops. It returns an error only before it has reported anything,
// or that of ctx.
func (w *valueWatch) subscribe(ctx context.Context) error {
	b := w.c.NewSubscription().Interval(w.interval).SamplingInterval(w.interval).Monitor(w.nodeIDs...)
	notifs := make(chan *PublishNotificationData, 256)
	sub, err := w.c.Subscribe(ctx, &b.params, notifs)
	if err != nil {
		return err
	}
	// The Subscription is deleted even if ctx is done.
	defer func() { _ = sub.Cancel(context.WithoutCancel(ctx)) }()
	res, err := sub.Monitor(ctx, b.ts, b.monitorReq...)
	if err != nil {
		return err
	}
	for i, r := range res.Results {
		if r.StatusCode != ua.StatusOK {
			dv := &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: r.StatusCode}
			if !w.report(i, dv, false) {
				return nil
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case n := <-notifs:
			if !w.notified(n) {
				return nil
			}
		}
	}
}

// notified reports what n says, and tells whether the consumer goes on.
func (w *valueWatch) notified(n *PublishNotificationData) bool {
	if n.Error != nil {
		return w.reportError(n.Error)
	}
	switch v := n.Value.(type) {
	case *ua.DataChangeNotification:
		for _, item := range v.MonitoredItems {
			if item == nil || item.Value == nil || int64(item.ClientHandle) >= int64(len(w.nodeIDs)) {
				continue
			}
			if !w.report(int(item.ClientHandle), item.Value, false) {
				return false
			}
		}
	case *ua.StatusChangeNotification:
		return w.reportError(fmt.Errorf("opcua: status of the subscription: %w", v.Status))
	}
	return true
}

// read reports the values with Read until ctx is done or the consumer stops.
func (w *valueWatch) read(ctx context.Context) error {
	last := make([]*ua.DataValue, len(w.nodeIDs))
	ns := namespacesWith(ctx, w.c, w.nodeIDs)
	for {
		values, err := w.readValues(ctx, ns)
		if err != nil && ctx.Err() == nil && !w.reportError(err) {
			return nil
		}
		for i, dv := range values {
			if last[i] != nil && sameStatusValue(last[i], dv) {
				continue
			}
			last[i] = dv
			if !w.report(i, dv, true) {
				return nil
			}
		}
		if err := pause(ctx, max(w.interval, minWatchReadInterval)); err != nil {
			return err
		}
	}
}

// readValues reads the nodes, whose namespace indexes are those of the table
// from. A node whose namespace the server does not have is one it does not
// have.
func (w *valueWatch) readValues(ctx context.Context, from []string) ([]*ua.DataValue, error) {
	if len(from) == 0 {
		return w.c.ReadValues(ctx, w.nodeIDs...)
	}
	ctx, in := w.c.withSentIn(ctx)
	for {
		session := w.c.Session()
		in.Store(session)
		to, _, err := w.c.sessionNamespaces(ctx)
		if err != nil {
			return nil, err
		}
		// Those of another session may have been read if the client has
		// replaced it meanwhile.
		values, err := w.readMapped(ctx, from, to)
		if err != nil || in.Load() == session {
			return values, err
		}
	}
}

// readMapped reads the nodes with the namespace indexes of the table to.
func (w *valueWatch) readMapped(ctx context.Context, from, to []string) ([]*ua.DataValue, error) {
	if slices.Equal(from, to) {
		return w.c.ReadValues(ctx, w.nodeIDs...)
	}
	var (
		m      = nsindex.New(from, to)
		values = make([]*ua.DataValue, len(w.nodeIDs))
		nodes  []*ua.NodeID
		at     []int
	)
	for i, n := range w.nodeIDs {
		if n = m.NodeID(n); n == nil {
			values[i] = &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadNodeIDUnknown}
			continue
		}
		nodes, at = append(nodes, n), append(at, i)
	}
	if len(nodes) == 0 {
		return values, nil
	}
	read, err := w.c.ReadValues(ctx, nodes...)
	if err != nil {
		return nil, err
	}
	for i, dv := range read {
		values[at[i]] = dv
	}
	return values, nil
}

// sameStatusValue tells whether a and b have the same status and value, as a
// server with the DataChangeTrigger STATUS_VALUE decides it: a value that
// stays NaN has not changed, and null and empty arrays and ByteStrings of the
// same type are equal (Part 4 §7.10).
func sameStatusValue(a, b *ua.DataValue) bool {
	if a.Status != b.Status {
		return false
	}
	if a.Value == nil || b.Value == nil {
		return a.Value == b.Value
	}
	if a.Value.Type() != b.Value.Type() {
		return false
	}
	av, bv := a.Value.Value(), b.Value.Value()
	return reflect.DeepEqual(av, bv) || sameElements(reflect.ValueOf(av), reflect.ValueOf(bv))
}

// sameElements compares two values that are not deeply equal: NaN equals NaN
// and an empty slice another one.
func sameElements(a, b reflect.Value) bool {
	if !a.IsValid() || !b.IsValid() || a.Type() != b.Type() {
		return false
	}
	switch a.Kind() {
	case reflect.Slice:
		if a.Len() != b.Len() {
			return false
		}
		for i := range a.Len() {
			if !sameElements(a.Index(i), b.Index(i)) {
				return false
			}
		}
		return true
	case reflect.Float32, reflect.Float64:
		return a.Float() == b.Float() || math.IsNaN(a.Float()) && math.IsNaN(b.Float())
	default:
		return reflect.DeepEqual(a.Interface(), b.Interface())
	}
}
