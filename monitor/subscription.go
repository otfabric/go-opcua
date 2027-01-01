// SPDX-License-Identifier: MIT

// Package monitor provides a high-level API for monitoring OPC UA nodes via subscriptions.
package monitor

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/goid"
	"github.com/otfabric/go-opcua/ua"
)

var (
	// DefaultCallbackBufferLen is the size of the internal buffer when using a callback-based subscription.
	DefaultCallbackBufferLen = 8192

	// ErrSlowConsumer is returned when a subscriber does not keep up with the incoming messages.
	ErrSlowConsumer = errors.ErrSlowConsumer
)

// ErrHandler is a function that is called when there is an out of band issue with delivery.
type ErrHandler func(*opcua.Client, *Subscription, error)

// MsgHandler is a function that is called for each new DataValue.
//
// It is called on a goroutine of the Subscription, one message after the
// other. A panic of the handler is recovered and handed to the [ErrHandler];
// a handler that ends the goroutine (runtime.Goexit) does not stop the
// delivery of later messages (see [NodeMonitor.SetErrorHandler]). It is not
// called any more once [Subscription.Unsubscribe] has returned, which waits for
// a call that is running.
type MsgHandler func(*Subscription, *DataChangeMessage)

// DataChangeMessage represents the changed DataValue from the server. It also includes a reference
// to the sending NodeID and error (if any).
type DataChangeMessage struct {
	*ua.DataValue
	Error  error
	NodeID *ua.NodeID
}

// NodeMonitor creates new subscriptions.
type NodeMonitor struct {
	client            *opcua.Client
	nextClientHandle  uint32
	errHandlerCB      ErrHandler
	noUnsubscribeWait bool
}

// Item is a struct to manage Monitored Items.
type Item struct {
	id     uint32     // from server
	nodeID *ua.NodeID // from request
	handle uint32     // client provided
}

// ID returns the MonitorItemID set by the server.
func (m *Item) ID() uint32 {
	return m.id
}

// NodeID returns the NodeID for the Item.
func (m *Item) NodeID() *ua.NodeID {
	return m.nodeID
}

// ItemError reports that the server rejected the creation of a single monitored
// item within a batch. Failing items are reported individually so that one bad
// node ID does not fail the whole batch; the valid items are still monitored.
// Recover the individual failures with errors.As:
//
//	items, err := sub.AddMonitorItems(ctx, reqs...)
//	var itemErr *monitor.ItemError
//	if errors.As(err, &itemErr) {
//		// itemErr.NodeID / itemErr.StatusCode
//	}
type ItemError struct {
	NodeID     *ua.NodeID
	StatusCode ua.StatusCode
}

// Error implements the error interface.
func (e *ItemError) Error() string {
	return fmt.Sprintf("monitor: monitored item for node %s rejected: %s", e.NodeID, e.StatusCode)
}

// Unwrap exposes the underlying status code so errors.Is(err, ua.StatusBad...)
// keeps working against an ItemError.
func (e *ItemError) Unwrap() error {
	return e.StatusCode
}

// Request is a struct to manage a request to monitor a node or modify a monitored node.
type Request struct {
	NodeID               *ua.NodeID
	MonitoringMode       ua.MonitoringMode
	MonitoringParameters *ua.MonitoringParameters
	handle               uint32
}

// Subscription is an instance of an active subscription.
// Nodes can be added and removed concurrently.
type Subscription struct {
	delivered        atomic.Uint64
	dropped          atomic.Uint64
	monitor          *NodeMonitor
	sub              *opcua.Subscription
	internalNotifyCh chan *opcua.PublishNotificationData
	closed           chan struct{}
	closeOnce        sync.Once
	mu               sync.RWMutex
	handles          map[uint32]*ua.NodeID
	itemLookup       map[uint32]Item
	// removing are the items whose removal is under way: the other
	// methods do not find them any more.
	removing    map[uint32]bool
	errHandlers atomic.Int32 // calls of the ErrHandler running
	// pumpID is the goroutine of the pump, pumpDone is closed when it has
	// ended for good.
	pumpID   atomic.Uint64
	pumpDone chan struct{}
}

// NewNodeMonitor creates a new NodeMonitor.
func NewNodeMonitor(client *opcua.Client) (*NodeMonitor, error) {
	m := &NodeMonitor{
		client:           client,
		nextClientHandle: 100,
	}

	return m, nil
}

func newSubscription(ctx context.Context, m *NodeMonitor, params *opcua.SubscriptionParameters, notifyChanLength int, nodes ...string) (*Subscription, error) {
	if params == nil {
		params = &opcua.SubscriptionParameters{}
	}

	s := &Subscription{
		monitor:          m,
		closed:           make(chan struct{}),
		pumpDone:         make(chan struct{}),
		internalNotifyCh: make(chan *opcua.PublishNotificationData, notifyChanLength),
		handles:          make(map[uint32]*ua.NodeID),
		itemLookup:       make(map[uint32]Item),
	}

	var err error
	if s.sub, err = m.client.Subscribe(ctx, params, s.internalNotifyCh); err != nil {
		return nil, err
	}

	if err = s.AddNodes(ctx, nodes...); err != nil {
		// The caller gets no Subscription to end. ctx may be why it failed.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonTimeout)
		defer cancel()
		_ = s.sub.Cancel(ctx)
		return nil, err
	}

	return s, nil
}

// abandonTimeout is how long the deletion of a subscription whose nodes could not
// be added may take.
const abandonTimeout = 5 * time.Second

// SetErrorHandler sets an optional callback for async errors. Each error is
// handled in a goroutine of its own; an error of a subscription that has 64 of
// them running is dropped.
func (m *NodeMonitor) SetErrorHandler(cb ErrHandler) {
	m.errHandlerCB = cb
}

// SetUnsubscribeWait sets whether [Subscription.Unsubscribe] waits for the
// MsgHandler to return, which is the default. With false it returns while the
// handler may still run and get further messages, as in the versions before
// v1.98.0. Call it before the first Subscribe or ChanSubscribe.
func (m *NodeMonitor) SetUnsubscribeWait(wait bool) {
	m.noUnsubscribeWait = !wait
}

// Subscribe creates a new callback-based subscription and an optional list of nodes.
// The caller must call `Unsubscribe` to stop and clean up resources. Canceling the context
// will also cause the subscription to stop, but `Unsubscribe` must still be called.
func (m *NodeMonitor) Subscribe(ctx context.Context, params *opcua.SubscriptionParameters, cb MsgHandler, nodes ...string) (*Subscription, error) {
	sub, err := newSubscription(ctx, m, params, DefaultCallbackBufferLen, nodes...)
	if err != nil {
		return nil, err
	}

	go sub.pump(ctx, nil, cb)

	return sub, nil
}

// ChanSubscribe creates a new channel-based subscription and an optional list of nodes.
// The channel should be deep enough to allow some buffering, otherwise `ErrSlowConsumer` is sent
// via the monitor's `ErrHandler`.
// The caller must call `Unsubscribe` to stop and clean up resources. Canceling the context
// will also cause the subscription to stop, but `Unsubscribe` must still be called.
func (m *NodeMonitor) ChanSubscribe(ctx context.Context, params *opcua.SubscriptionParameters, ch chan<- *DataChangeMessage, nodes ...string) (*Subscription, error) {
	sub, err := newSubscription(ctx, m, params, 16, nodes...)
	if err != nil {
		return nil, err
	}

	go sub.pump(ctx, ch, nil)

	return sub, nil
}

// maxErrHandlers is how many calls of the ErrHandler a subscription has running.
const maxErrHandlers = 64

func (s *Subscription) sendError(err error) {
	if err == nil || s.monitor.errHandlerCB == nil {
		return
	}
	// A server decides how many errors there are: they must not pile up
	// behind a handler that is slower.
	if s.errHandlers.Add(1) > maxErrHandlers {
		s.errHandlers.Add(-1)
		return
	}
	go func() {
		defer s.errHandlers.Add(-1)
		s.monitor.errHandlerCB(s.monitor.client, s, err)
	}()
}

// pump reads from the internal channel and writes to the channel of the
// application or calls its MsgHandler. A MsgHandler that ends the goroutine
// of the pump (runtime.Goexit) does not end the delivery: the pump goes on
// on a new goroutine, and the ErrHandler gets an error wrapping
// errors.ErrCallbackExited. Without that, the internal channel would fill
// and hold up the subscriptions of the client.
func (s *Subscription) pump(ctx context.Context, notifyCh chan<- *DataChangeMessage, cb MsgHandler) {
	returned := false
	s.pumpID.Store(goid.ID())
	defer s.pumpExited(ctx, notifyCh, cb, &returned)
	s.pumpLoop(ctx, notifyCh, cb)
	returned = true
}

// pumpExited starts the pump again when it did not return, and ends it for good
// when it did.
func (s *Subscription) pumpExited(ctx context.Context, notifyCh chan<- *DataChangeMessage, cb MsgHandler, returned *bool) {
	if *returned {
		close(s.pumpDone)
		return
	}
	// deliver recovers the panics of the MsgHandler.
	s.sendError(fmt.Errorf("monitor: subscription %d: %w", s.sub.ID(), errors.ErrCallbackExited))
	go s.pump(ctx, notifyCh, cb)
}

// deliver calls the MsgHandler with msg. A panic of the handler is recovered
// and handed to the ErrHandler, wrapping errors.ErrCallbackPanicked; msg
// does not count as delivered.
func (s *Subscription) deliver(cb MsgHandler, msg *DataChangeMessage) {
	defer func() {
		if r := recover(); r != nil {
			s.sendError(fmt.Errorf("monitor: subscription %d: %w: %v", s.sub.ID(), errors.ErrCallbackPanicked, r))
		}
	}()
	cb(s, msg)
	s.delivered.Add(1)
}

// pumpLoop is the loop of pump.
func (s *Subscription) pumpLoop(ctx context.Context, notifyCh chan<- *DataChangeMessage, cb MsgHandler) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.closed:
			return
		case msg := <-s.internalNotifyCh:
			if msg.Error != nil {
				// A notification with an error has no value.
				s.sendError(msg.Error)
				continue
			}

			if id := s.sub.ID(); msg.SubscriptionID != id {
				s.sendError(fmt.Errorf("%w: message sub id %v does not match sub id %v", errors.ErrInvalidSubscriptionID, msg.SubscriptionID, id))
				continue
			}

			// Backpressure detection: check if the notification channel is full.
			// The len() check is inherently racy but acceptable as a heuristic.
			if cb != nil && cap(s.internalNotifyCh) > 0 {
				if len(s.internalNotifyCh) == cap(s.internalNotifyCh) {
					s.sendError(ErrSlowConsumer)
					s.dropped.Add(1)
					continue
				}
			}

			switch v := msg.Value.(type) {
			case *ua.DataChangeNotification:
				for _, item := range v.MonitoredItems {
					if s.unsubscribed() {
						return
					}
					s.mu.RLock()
					nid, ok := s.handles[item.ClientHandle]
					s.mu.RUnlock()

					out := &DataChangeMessage{}

					if !ok {
						out.Error = fmt.Errorf("%w: handle %d", errors.ErrMonitoredItemNotFound, item.ClientHandle)
						// Error is delivered in out.Error; the handler callback receives it
						// via the DataChangeMessage, so no separate propagation is needed.
					} else {
						out.NodeID = nid
						out.DataValue = item.Value
					}

					if notifyCh != nil {
						select {
						case notifyCh <- out:
							s.delivered.Add(1)
						default:
							s.dropped.Add(1)
							s.sendError(ErrSlowConsumer)
						}
					} else if cb != nil {
						s.deliver(cb, out)
					} else {
						s.sendError(fmt.Errorf("monitor: internal error: neither channel nor callback is set"))
					}
				}
			default:
				s.sendError(fmt.Errorf("%w: %T", errors.ErrInvalidResponseType, msg.Value))
			}
		}
	}
}

// Modify modifies the subscription settings.
func (s *Subscription) Modify(ctx context.Context, params *opcua.SubscriptionParameters) error {
	_, err := s.sub.ModifySubscription(ctx, *params)
	return err
}

// Unsubscribe removes the subscription interests and cleans up any resources.
//
// It waits for the MsgHandler: once it has returned nil, the handler does not
// run and is not called again, and nothing is sent to the channel of
// [NodeMonitor.ChanSubscribe], which may then be closed. Messages that were not
// delivered yet are dropped. The wait ends with ctx; the error is then that of
// ctx, and the handler may still run.
//
// The handler itself may call Unsubscribe: there is nothing to wait for then,
// and the call that is running is the last one. A handler must not wait for
// another goroutine that is in Unsubscribe, for instance for a lock that this
// goroutine holds: both would wait until ctx ends. The calls of the ErrHandler,
// which have goroutines of their own, are not waited for.
// [NodeMonitor.SetUnsubscribeWait] turns the wait off.
func (s *Subscription) Unsubscribe(ctx context.Context) error {
	s.closeOnce.Do(func() { close(s.closed) })
	err := s.sub.Cancel(ctx)
	if s.monitor.noUnsubscribeWait || s.pumpID.Load() == goid.ID() {
		return err
	}
	select {
	case <-s.pumpDone:
		return err
	default:
	}
	select {
	case <-s.pumpDone:
	case <-ctx.Done():
		if err == nil {
			err = fmt.Errorf("monitor: subscription %d: the handler is still running: %w", s.sub.ID(), ctx.Err())
		}
	}
	return err
}

// unsubscribed reports whether Unsubscribe was called.
func (s *Subscription) unsubscribed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// Subscribed returns the number of currently subscribed to nodes.
func (s *Subscription) Subscribed() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.handles)
}

// SubscriptionID returns the underlying subscription id.
func (s *Subscription) SubscriptionID() uint32 {
	return s.sub.ID()
}

// Delivered returns the number of DataChangeMessages delivered.
func (s *Subscription) Delivered() uint64 {
	return s.delivered.Load()
}

// Dropped returns the number of DataChangeMessages dropped due to a slow consumer.
func (s *Subscription) Dropped() uint64 {
	return s.dropped.Load()
}

// AddNodes adds nodes defined by their string representation.
func (s *Subscription) AddNodes(ctx context.Context, nodes ...string) error {
	nodeIDs, err := parseNodeSlice(nodes...)
	if err != nil {
		return err
	}
	return s.AddNodeIDs(ctx, nodeIDs...)
}

// AddNodeIDs adds nodes.
func (s *Subscription) AddNodeIDs(ctx context.Context, nodes ...*ua.NodeID) error {
	requests := make([]Request, len(nodes))

	for i, node := range nodes {
		requests[i] = Request{
			NodeID:         node,
			MonitoringMode: ua.MonitoringModeReporting,
		}
	}
	_, err := s.AddMonitorItems(ctx, requests...)
	return err
}

// AddMonitorItems adds nodes with monitoring parameters to the subscription.
//
// The lock of the subscription is not held across the round trip: the
// handles are registered before it, so that notifications that arrive
// before the answer find their node, and the items are recorded after it.
func (s *Subscription) AddMonitorItems(ctx context.Context, nodes ...Request) ([]Item, error) {
	if len(nodes) == 0 {
		// some server implementionations allow an empty monitoreditemrequest, some don't.
		// beter to just return
		return nil, nil
	}

	toAdd := make([]*ua.MonitoredItemCreateRequest, 0)

	// Add handles and make requests
	s.mu.Lock()
	for i, node := range nodes {
		handle := atomic.AddUint32(&s.monitor.nextClientHandle, 1)
		s.handles[handle] = nodes[i].NodeID
		nodes[i].handle = handle

		request := opcua.NewMonitoredItemCreateRequestWithDefaults(node.NodeID, ua.AttributeIDValue, handle)
		// Zero-value Request.MonitoringMode means "use default" (Reporting).
		// Explicit Disabled must be set via SetMonitoringMode after create.
		if node.MonitoringMode != ua.MonitoringModeDisabled {
			request.MonitoringMode = node.MonitoringMode
		}

		if node.MonitoringParameters != nil {
			request.RequestedParameters = node.MonitoringParameters
			request.RequestedParameters.ClientHandle = handle
		}
		toAdd = append(toAdd, request)
	}
	s.mu.Unlock()
	// The handles were registered before the call; a call that created
	// nothing must not leave them behind.
	forget := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i := range nodes {
			delete(s.handles, nodes[i].handle)
		}
	}
	resp, err := s.sub.Monitor(ctx, ua.TimestampsToReturnBoth, toAdd...)
	if err != nil {
		forget()
		return nil, err
	}

	if resp.ResponseHeader.ServiceResult != ua.StatusOK {
		forget()
		return nil, resp.ResponseHeader.ServiceResult
	}

	if len(resp.Results) != len(toAdd) {
		forget()
		return nil, fmt.Errorf("%w: monitor items response length mismatch", errors.ErrInvalidResponseType)
	}
	var monitoredItems []Item
	var itemErrors []error
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, res := range resp.Results {
		if res.StatusCode != ua.StatusOK {
			// Report the rejected item individually and drop the handle we
			// speculatively registered, so the batch still succeeds for the
			// valid items.
			delete(s.handles, nodes[i].handle)
			itemErrors = append(itemErrors, &ItemError{
				NodeID:     nodes[i].NodeID,
				StatusCode: res.StatusCode,
			})
			continue
		}
		mn := Item{
			id:     res.MonitoredItemID,
			handle: nodes[i].handle,
			nodeID: toAdd[i].ItemToMonitor.NodeID,
		}
		s.itemLookup[res.MonitoredItemID] = mn
		monitoredItems = append(monitoredItems, mn)
	}

	// errors.Join returns nil when there are no per-item failures.
	return monitoredItems, errors.Join(itemErrors...)
}

// RemoveNodes removes nodes defined by their string representation.
func (s *Subscription) RemoveNodes(ctx context.Context, nodes ...string) error {
	nodeIDs, err := parseNodeSlice(nodes...)
	if err != nil {
		return err
	}
	return s.RemoveNodeIDs(ctx, nodeIDs...)
}

// RemoveNodeIDs removes nodes.
func (s *Subscription) RemoveNodeIDs(ctx context.Context, nodes ...*ua.NodeID) error {
	if len(nodes) == 0 {
		return nil
	}

	var toRemove []Item
	s.mu.RLock()
	for _, node := range nodes {
		for _, item := range s.itemLookup {
			if item.nodeID.String() == node.String() {
				toRemove = append(toRemove, item)
				break
			}
		}
	}
	s.mu.RUnlock()

	return s.RemoveMonitorItems(ctx, toRemove...)
}

// RemoveMonitorItems removes nodes. The lock of the subscription is not
// held across the round trip.
func (s *Subscription) RemoveMonitorItems(ctx context.Context, items ...Item) error {
	if len(items) == 0 {
		return nil
	}

	var toRemove []uint32
	s.mu.Lock()
	for _, item := range items {
		if _, ok := s.itemLookup[item.id]; !ok || s.removing[item.id] {
			s.mu.Unlock()
			return fmt.Errorf("%w: item %v", errors.ErrMonitoredItemNotFound, item.id)
		}
		toRemove = append(toRemove, item.id)
	}
	if s.removing == nil {
		s.removing = map[uint32]bool{}
	}
	for _, id := range toRemove {
		s.removing[id] = true
	}
	s.mu.Unlock()

	// The items are forgotten only once the server has answered: if the
	// call fails they are still monitored there and must stay known here
	// (their notifications keep arriving and can be removed again).
	resp, err := s.sub.Unmonitor(ctx, toRemove...)
	s.mu.Lock()
	for _, id := range toRemove {
		delete(s.removing, id)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}

	if resp.ResponseHeader.ServiceResult != ua.StatusOK {
		return resp.ResponseHeader.ServiceResult
	}

	if len(resp.Results) != len(toRemove) {
		return fmt.Errorf("%w: unmonitor items response length mismatch", errors.ErrInvalidResponseType)
	}

	// A Bad result means the server does not have the item (any more):
	// it is gone either way.
	s.mu.Lock()
	for _, item := range items {
		delete(s.itemLookup, item.id)
		delete(s.handles, item.handle)
	}
	s.mu.Unlock()
	for _, res := range resp.Results {
		if res != ua.StatusOK {
			return res
		}
	}

	return nil
}

// ModifyMonitorItems modifies nodes with monitoring parameters to the subscription.
// The lock of the subscription is not held across the round trip.
func (s *Subscription) ModifyMonitorItems(ctx context.Context, nodes ...Request) error {
	if len(nodes) == 0 {
		return nil
	}

	toModify := make([]*ua.MonitoredItemModifyRequest, 0)
	s.mu.RLock()

	for _, node := range nodes {
		found := false
		for _, item := range s.itemLookup {
			if item.nodeID.String() != node.NodeID.String() || s.removing[item.id] {
				continue
			}
			found = true

			if node.MonitoringParameters == nil {
				break
			}

			request := &ua.MonitoredItemModifyRequest{
				MonitoredItemID:     item.id,
				RequestedParameters: node.MonitoringParameters,
			}
			request.RequestedParameters.ClientHandle = item.handle
			toModify = append(toModify, request)
			break
		}
		if !found {
			s.mu.RUnlock()
			return fmt.Errorf("%w: node %v", errors.ErrMonitoredItemNotFound, node.NodeID)
		}
	}
	s.mu.RUnlock()

	resp, err := s.sub.ModifyMonitoredItems(ctx, ua.TimestampsToReturnBoth, toModify...)
	if err != nil {
		return err
	}

	if resp.ResponseHeader.ServiceResult != ua.StatusOK {
		return resp.ResponseHeader.ServiceResult
	}

	if len(resp.Results) != len(toModify) {
		return fmt.Errorf("%w: modify monitored items response length mismatch", errors.ErrInvalidResponseType)
	}

	for _, res := range resp.Results {
		if res.StatusCode != ua.StatusOK {
			return res.StatusCode
		}
	}

	return nil
}

// SetMonitoringModeForNodes sets the monitoring mode for nodes defined by their string representation.
func (s *Subscription) SetMonitoringModeForNodes(ctx context.Context, monitoringMode ua.MonitoringMode, nodes ...string) error {
	nodeIDs, err := parseNodeSlice(nodes...)
	if err != nil {
		return err
	}

	return s.SetMonitoringModeForNodeIDs(ctx, monitoringMode, nodeIDs...)
}

// SetMonitoringModeForNodeIDs sets the monitoring mode for nodes.
func (s *Subscription) SetMonitoringModeForNodeIDs(ctx context.Context, monitoringMode ua.MonitoringMode, nodes ...*ua.NodeID) error {
	if len(nodes) == 0 {
		return nil
	}

	var toSet []Item
	s.mu.RLock()
	for _, node := range nodes {
		for _, item := range s.itemLookup {
			if item.nodeID.String() == node.String() && !s.removing[item.id] {
				toSet = append(toSet, item)
				break
			}
		}
	}
	s.mu.RUnlock()

	return s.SetMonitoringMode(ctx, monitoringMode, toSet...)
}

// SetMonitoringMode sets the monitoring mode for nodes.
func (s *Subscription) SetMonitoringMode(ctx context.Context, monitoringMode ua.MonitoringMode, items ...Item) error {
	if len(items) == 0 {
		return nil
	}

	toSet := make([]uint32, 0)
	for _, item := range items {
		toSet = append(toSet, item.id)
	}

	resp, err := s.sub.SetMonitoringMode(ctx, monitoringMode, toSet...)
	if err != nil {
		return err
	}

	if resp.ResponseHeader.ServiceResult != ua.StatusOK {
		return resp.ResponseHeader.ServiceResult
	}

	if len(resp.Results) != len(toSet) {
		return fmt.Errorf("%w: set monitoring mode response length mismatch", errors.ErrInvalidResponseType)
	}

	for _, statusCode := range resp.Results {
		if statusCode != ua.StatusOK {
			return statusCode
		}
	}

	return nil
}

// Stats returns statistics for the subscription.
func (s *Subscription) Stats(ctx context.Context) (*ua.SubscriptionDiagnosticsDataType, error) {
	return s.sub.Stats(ctx)
}

func parseNodeSlice(nodes ...string) ([]*ua.NodeID, error) {
	var err error

	nodeIDs := make([]*ua.NodeID, len(nodes))

	for i, node := range nodes {
		if nodeIDs[i], err = ua.ParseNodeID(node); err != nil {
			return nil, err
		}
	}

	return nodeIDs, nil
}
