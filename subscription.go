// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/stats"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

const (
	DefaultSubscriptionMaxNotificationsPerPublish = 10000
	DefaultSubscriptionLifetimeCount              = 10000
	DefaultSubscriptionMaxKeepAliveCount          = 3000
	DefaultSubscriptionInterval                   = 100 * time.Millisecond
	DefaultSubscriptionPriority                   = 0
)

// Subscription represents an active OPC-UA subscription on the server.
//
// A subscription receives periodic notifications about data changes and events
// from monitored items. Notifications are delivered to the Notifs channel as
// [SubscriptionParameters].Delivery selects: by default the client waits for
// the channel, see [DeliveryPolicy].
//
// Create a subscription with [Client.Subscribe] or [SubscriptionBuilder.Start].
// Add monitored items with [Subscription.Monitor]. Call [Subscription.Cancel]
// when done to clean up resources on both client and server.
//
// The RevisedPublishingInterval, RevisedLifetimeCount, and
// RevisedMaxKeepAliveCount fields contain the values negotiated with the
// server, which may differ from the requested values.
type Subscription struct {
	SubscriptionID            uint32
	RevisedPublishingInterval time.Duration
	RevisedLifetimeCount      uint32
	RevisedMaxKeepAliveCount  uint32
	Notifs                    chan<- *PublishNotificationData
	params                    *SubscriptionParameters
	paramsMu                  sync.Mutex
	items                     map[uint32]*monitoredItem
	recreating                map[uint32]*monitoredItem // the items while they are recreated; guarded by itemsMu
	nextItemID                uint32                    // see stableItemIDNeedsLock; guarded by itemsMu
	itemsMu                   sync.Mutex
	lastSeq                   uint32
	nextSeq                   uint32
	c                         *Client

	// idMu guards SubscriptionID, which changes when the subscription is
	// recreated after a reconnect while other goroutines use it. Code in
	// this package reads it through id().
	idMu sync.RWMutex

	// publishingDisabled is the publishing mode SetPublishingMode of the
	// application last set on the server. The mode the subscription should
	// have also depends on a suspension of its delivery (publishingWanted);
	// a recreated subscription is created with it (Part 4 §5.14.2.2,
	// publishingEnabled). appliedID and appliedEnabled are the mode last
	// applied, and the server subscription it was applied to;
	// modeRunning is set while applyPublishingMode has a goroutine that
	// applies the mode wanted. Guarded by paramsMu.
	publishingDisabled bool
	appliedID          uint32
	appliedEnabled     bool
	modeRunning        bool
	// modeGate serialises the SetPublishingMode requests of the
	// subscription, those of the application and of the reconciler, so
	// that the mode recorded is the one the server applied last. It is
	// taken with the context of the request, never across anything else.
	modeGate ctxGate

	// triggers holds the triggering links SetTriggering created on the
	// server, by the ids the caller knows the items by: triggering item ->
	// items to report. A recreation gives the items new server ids and the
	// new subscription has no links, so they are created again (Part 4
	// §5.13.5). Guarded by itemsMu.
	triggers map[uint32]map[uint32]struct{}

	// needsRecreate is set when recreating the subscription after a
	// reconnect failed. The next recovery then recreates it instead of
	// trying to transfer and republish it. Guarded by Client.subMux.
	needsRecreate bool

	// outForRecreate is set while recreateSubscription has the subscription
	// out of the client: a Cancel meanwhile leaves the deletion to the
	// recreation. cancelRequested is set by Cancel. Both are guarded by the
	// client's subMux, which makes the decision of Cancel and that of the
	// recreation one.
	outForRecreate  bool
	cancelRequested bool
	// recreated is when the subscription, which had ended on the server, was
	// recreated last. Guarded by the subMux of the client.
	recreated time.Time

	// lastActivity is when the server last sent a message for the
	// subscription (unix nanoseconds), or when the client last had reason
	// to start counting anew. See Client.markSilentSubscriptions.
	lastActivity atomic.Int64

	// session is the session the client last put the subscription in: the
	// one it was created in, or the one the client transferred it to. A
	// Good_SubscriptionTransferred from another session is not news: the
	// client moved the subscription itself.
	session atomic.Pointer[Session]

	// cancelled is closed by Cancel. It releases a notification that is
	// being handed to Notifs: the consumer of a cancelled subscription
	// usually stops reading, and the client's single publish loop must not
	// block on it forever.
	cancelled  chan struct{}
	cancelOnce sync.Once

	// delivery is the queue of the notifications of the subscription for
	// Notifs. Set before the subscription is registered, and not changed
	// after that.
	delivery *deliveryQueue

	// notifsClosed is set when a send on Notifs panicked because the
	// application closed the channel, see notifsClosedStop.
	notifsClosed atomic.Bool
}

// SubscriptionParameters configures a subscription's behavior.
//
// Fields that are left at their zero value will use the defaults:
//   - Interval: 100ms
//   - LifetimeCount: 10000
//   - MaxKeepAliveCount: 3000
//   - MaxNotificationsPerPublish: 10000
//   - Priority: 0
//   - Delivery: DeliveryBlock, without a queue
type SubscriptionParameters struct {
	Interval                   time.Duration
	LifetimeCount              uint32
	MaxKeepAliveCount          uint32
	MaxNotificationsPerPublish uint32
	Priority                   uint8

	// Delivery is how notifications are handed to the channel of the
	// subscription, see [DeliveryPolicy]. With DeliveryDropNewest or
	// DeliveryDropOldest, DeliveryQueueSize is the number of notifications
	// the queue of the subscription holds, and must be positive; with
	// DeliveryBlock it is the number of NotificationMessages, 0 for the
	// default, and otherwise larger than the headroom (see DeliveryBlock).
	// [Client.Subscribe] returns an error for any other combination: there
	// is no unbounded queue.
	//
	// Both are read by Subscribe only: the delivery of a subscription is
	// not changed by [Subscription.ModifySubscription] or a recreation.
	Delivery          DeliveryPolicy
	DeliveryQueueSize int
}

type monitoredItem struct {
	req *ua.MonitoredItemCreateRequest
	res *ua.MonitoredItemCreateResult
	ts  ua.TimestampsToReturn

	// serverID is the id the server currently knows the item by. The key of
	// Subscription.items is the id the caller was given by Monitor; the two
	// are the same until the subscription is recreated after a reconnect,
	// when the server assigns new ids. See [Subscription.Monitor].
	serverID uint32

	// itemNS and paramsNS are the namespace tables the indexes of the
	// ItemToMonitor and of the RequestedParameters of req are in. A new
	// session may have another one, see Subscription.remapped.
	itemNS, paramsNS []string
}

// stableItemIDNeedsLock returns the id under which a new monitored item is
// handed to the caller: the server's id, unless that id already denotes
// another item of this subscription (possible once a recreation has given the
// existing items new server ids), in which case an unused one is chosen.
// itemsMu must be held.
func (s *Subscription) stableItemIDNeedsLock(serverID uint32) uint32 {
	if _, taken := s.items[serverID]; !taken {
		return serverID
	}
	for {
		s.nextItemID++
		if s.nextItemID == 0 {
			continue
		}
		id := s.nextItemID | 1<<31 // away from the small ids servers hand out
		if _, taken := s.items[id]; !taken {
			return id
		}
	}
}

// serverItemIDNeedsLock translates an id held by the caller into the id the
// server knows the item by. An id that denotes no item is passed through, so
// the server reports it as invalid. itemsMu must be held.
func (s *Subscription) serverItemIDNeedsLock(id uint32) uint32 {
	if item, ok := s.items[id]; ok {
		return item.serverID
	}
	return id
}

func (s *Subscription) serverItemIDs(ids []uint32) []uint32 {
	if ids == nil {
		return nil
	}
	out := make([]uint32, len(ids))
	s.itemsMu.Lock()
	for i, id := range ids {
		out[i] = s.serverItemIDNeedsLock(id)
	}
	s.itemsMu.Unlock()
	return out
}

// NewMonitoredItemCreateRequestWithDefaults creates a MonitoredItemCreateRequest
// with sensible defaults: reporting mode, queue size of 10, discard oldest,
// and no filter. If attributeID is 0, it defaults to AttributeIDValue.
func NewMonitoredItemCreateRequestWithDefaults(nodeID *ua.NodeID, attributeID ua.AttributeID, clientHandle uint32) *ua.MonitoredItemCreateRequest {
	if attributeID == 0 {
		attributeID = ua.AttributeIDValue
	}
	return &ua.MonitoredItemCreateRequest{
		ItemToMonitor: &ua.ReadValueID{
			NodeID:       nodeID,
			AttributeID:  attributeID,
			DataEncoding: &ua.QualifiedName{},
		},
		MonitoringMode: ua.MonitoringModeReporting,
		RequestedParameters: &ua.MonitoringParameters{
			ClientHandle:     clientHandle,
			DiscardOldest:    true,
			Filter:           nil,
			QueueSize:        10,
			SamplingInterval: 0.0,
		},
	}
}

// NewDataChangeFilter returns a DataChangeFilter (Part 4 §7.22.2) wrapped for
// use as [ua.MonitoringParameters].Filter of a monitored item on the Value
// attribute:
//
//	req := opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, 1)
//	req.RequestedParameters.Filter = opcua.NewDataChangeFilter(
//	    ua.DataChangeTriggerStatusValue, ua.DeadbandTypeAbsolute, 0.5)
//
// trigger selects what counts as a change (status only, status or value, or
// status, value or source timestamp). deadbandType and deadbandValue suppress
// value changes that stay within the deadband of the last reported value:
// [ua.DeadbandTypeAbsolute] takes the absolute change, [ua.DeadbandTypePercent]
// a percentage (0–100) of the node's EURange, and [ua.DeadbandTypeNone]
// ignores deadbandValue. A deadband needs a numeric variable; the server
// answers the item with a Bad status when it cannot apply the filter.
func NewDataChangeFilter(trigger ua.DataChangeTrigger, deadbandType ua.DeadbandType, deadbandValue float64) *ua.ExtensionObject {
	return ua.NewExtensionObject(&ua.DataChangeFilter{
		Trigger:       trigger,
		DeadbandType:  uint32(deadbandType),
		DeadbandValue: deadbandValue,
	})
}

// PublishNotificationData contains a notification received from a subscription.
//
// Check Error first — if non-nil, Value will be nil. When Error is nil,
// Value contains the notification which can be a [*ua.DataChangeNotification],
// [*ua.EventNotificationList], or [*ua.StatusChangeNotification].
type PublishNotificationData struct {
	SubscriptionID uint32
	Error          error
	Value          ua.Notification
}

// ID returns the id the server knows the subscription by now. It changes when
// the subscription is recreated; unlike the field SubscriptionID, ID may be
// read at any time.
func (s *Subscription) ID() uint32 { return s.id() }

// id returns the current subscription id.
func (s *Subscription) id() uint32 {
	s.idMu.RLock()
	defer s.idMu.RUnlock()
	return s.SubscriptionID
}

// setID sets the subscription id after the server assigned a new one.
func (s *Subscription) setID(id uint32) {
	s.idMu.Lock()
	s.SubscriptionID = id
	s.idMu.Unlock()
}

// Cancel stops the subscription and removes it
// from the client and the server.
//
// While the client recreates the subscription (after a reconnect, or when
// the server lost it), Cancel returns at once: the recreation deletes the
// subscription it made on the server, within the RequestTimeout.
//
// With a delivery queue, Cancel ends its goroutine and waits for it (or for
// ctx); the notifications still queued are discarded.
func (s *Subscription) Cancel(ctx context.Context) error {
	stats.Subscription().Add("Cancel", 1)
	if s.cancelled != nil {
		s.cancelOnce.Do(func() { close(s.cancelled) })
	}
	if s.delivery != nil {
		s.c.endDelivery(ctx, s.delivery)
	}
	// The subscription is looked up by identity, and its id is read under
	// the client's subscription lock: a reconnect may be recreating it right
	// now, which gives it a new id. Cancelling "the old id" would leave the
	// recreated subscription registered and alive on the server.
	id, recreated := s.c.forgetSubscriptionOf(ctx, s)
	if recreated {
		// The recreation deleted the old subscription and deletes the new
		// one when it sees the Cancel.
		return nil
	}
	return s.delete(ctx, id)
}

// errRecreationCancelled is the error of a recreation of a subscription that
// was cancelled meanwhile.
var errRecreationCancelled = fmt.Errorf("opcua: subscription cancelled while it was recreated: %w", ua.StatusBadSubscriptionIDInvalid)

// delete removes the subscription with the given id from the server.
func (s *Subscription) delete(ctx context.Context, id uint32) error {
	req := &ua.DeleteSubscriptionsRequest{
		SubscriptionIDs: []uint32{id},
	}

	res, err := send[ua.DeleteSubscriptionsResponse](ctx, s.c, req)

	switch {
	case err != nil:
		return err
	case len(res.Results) != 1:
		// The number of results is the server's to get right; a response
		// with another number must not take the application down.
		return unknownOutcome(ua.StatusBadUnknownResponse)
	case res.Results[0] == ua.StatusOK:
		s.itemsMu.Lock()
		s.items = make(map[uint32]*monitoredItem)
		s.itemsMu.Unlock()
		return nil
	default:
		return res.Results[0]
	}
}

func (s *Subscription) ModifySubscription(ctx context.Context, params SubscriptionParameters) (*ua.ModifySubscriptionResponse, error) {
	stats.Subscription().Add("ModifySubscription", 1)

	params.setDefaults()
	req := &ua.ModifySubscriptionRequest{
		SubscriptionID:              s.id(),
		RequestedPublishingInterval: float64(params.Interval.Milliseconds()),
		RequestedLifetimeCount:      params.LifetimeCount,
		RequestedMaxKeepAliveCount:  params.MaxKeepAliveCount,
		MaxNotificationsPerPublish:  params.MaxNotificationsPerPublish,
		Priority:                    params.Priority,
	}

	res, err := send[ua.ModifySubscriptionResponse](ctx, s.c, req)

	if err != nil {
		return nil, err
	}

	// update subscription parameters and revised subscription parameters.
	// The revised values are read by the publish loop (publishTimeout) and
	// may be modified by several goroutines, so they share paramsMu.
	s.paramsMu.Lock()
	s.params = &params
	s.RevisedPublishingInterval = time.Duration(res.RevisedPublishingInterval) * time.Millisecond
	s.RevisedLifetimeCount = res.RevisedLifetimeCount
	s.RevisedMaxKeepAliveCount = res.RevisedMaxKeepAliveCount
	s.paramsMu.Unlock()

	return res, nil
}

// Monitor creates monitored items on the server for data change or event notifications.
// If the server closes the connection (e.g. because it does not support event or alarm
// subscriptions), the returned error wraps io.EOF with a message suggesting that the
// server may not support event or alarm subscriptions; callers can use errors.Is(err, io.EOF).
//
// The MonitoredItemID of each result stays valid for the life of the
// subscription: [Subscription.Unmonitor], [Subscription.ModifyMonitoredItems],
// [Subscription.SetMonitoringMode] and [Subscription.SetTriggering] accept it
// even after the subscription was recreated on the server following a
// reconnect, when the server knows the item by a new id. For that reason the
// id can differ from the one on the wire.
func (s *Subscription) Monitor(ctx context.Context, ts ua.TimestampsToReturn, items ...*ua.MonitoredItemCreateRequest) (*ua.CreateMonitoredItemsResponse, error) {
	stats.Subscription().Add("Monitor", 1)
	stats.Subscription().Add("MonitoredItems", int64(len(items)))

	lasting := make([]*ua.MonitoredItemCreateRequest, len(items))
	for i, item := range items {
		lasting[i] = s.c.lasting(item)
	}
	ns := namespacesWith(ctx, s.c, lasting)

	// Part 4, 5.13.2.2 CreateMonitoredItems Service Parameters
	subID := s.id()
	res, err := s.createItems(ctx, subID, ts, items, func(done *ua.CreateMonitoredItemsResponse) {
		s.deleteCreatedItems(ctx, subID, done)
	})
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("connection closed while creating monitored items (server may not support event or alarm subscriptions): %w", err)
		}
		return nil, err
	}

	// One result per item: anything else is not an answer to this request.
	// (Indexing the results of a short response panicked, with the lock on
	// the items held.)
	if len(res.Results) != len(items) {
		return nil, unknownOutcome(fmt.Errorf("opcua: %d results for %d monitored items: %w", len(res.Results), len(items), ua.StatusBadUnknownResponse))
	}

	// store monitored items
	s.itemsMu.Lock()
	for i, item := range lasting {
		result := res.Results[i]
		// An item the server rejected does not exist. Remembering it would
		// make every later recreation of the subscription (after a reconnect)
		// replay the failing request and abort, taking the items that did
		// succeed down with it.
		if result == nil || result.StatusCode != ua.StatusOK {
			continue
		}
		serverID := result.MonitoredItemID
		id := s.stableItemIDNeedsLock(serverID)
		result.MonitoredItemID = id
		s.items[id] = &monitoredItem{
			req:      item,
			res:      result,
			ts:       ts,
			serverID: serverID,
			itemNS:   ns,
			paramsNS: ns,
		}
	}
	s.itemsMu.Unlock()

	// The subscription was recreated (after a reconnect, or because the
	// server had dropped it) while the request was on its way: the items
	// were created in the subscription that no longer exists, and the
	// recreation may have run before they were stored above. Have it done
	// again with them, or they would never report.
	if s.id() != subID {
		s.c.recreateSubscriptionLater(s)
	}

	return res, err
}

func (s *Subscription) Unmonitor(ctx context.Context, monitoredItemIDs ...uint32) (*ua.DeleteMonitoredItemsResponse, error) {
	stats.Subscription().Add("Unmonitor", 1)
	stats.Subscription().Add("UnmonitoredItems", int64(len(monitoredItemIDs)))

	return sendSplit(s.itemChunks(ctx, len(monitoredItemIDs)), "monitored items to delete",
		func(r *ua.DeleteMonitoredItemsResponse) responseFields[ua.StatusCode] {
			return responseFields[ua.StatusCode]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.DeleteMonitoredItemsResponse, error) {
			ids := monitoredItemIDs[lo:hi]
			res, err := send[ua.DeleteMonitoredItemsResponse](ctx, s.c, &ua.DeleteMonitoredItemsRequest{
				MonitoredItemIDs: s.serverItemIDs(ids),
				SubscriptionID:   s.id(),
			})
			if err == nil {
				s.forgetItems(ids)
			}
			return res, err
		}, nil, true)
}

// forgetItems removes monitored items, and their triggering links: "When a
// MonitoredItem is deleted, its triggered item links are also deleted"
// (Part 4 §5.13.6.1), and so is the link to a deleted item to report
// (§5.13.1.6).
func (s *Subscription) forgetItems(ids []uint32) {
	s.itemsMu.Lock()
	defer s.itemsMu.Unlock()
	for _, id := range ids {
		delete(s.items, id)
		delete(s.recreating, id)
		delete(s.triggers, id)
		for trigger, links := range s.triggers {
			delete(links, id)
			if len(links) == 0 {
				delete(s.triggers, trigger)
			}
		}
	}
}

func (s *Subscription) ModifyMonitoredItems(ctx context.Context, ts ua.TimestampsToReturn, items ...*ua.MonitoredItemModifyRequest) (*ua.ModifyMonitoredItemsResponse, error) {
	stats.Subscription().Add("ModifyMonitoredItems", 1)
	stats.Subscription().Add("ModifiedMonitoredItems", int64(len(items)))

	var err error
	s.itemsMu.Lock()
	for _, item := range items {
		id := item.MonitoredItemID
		if _, exists := s.items[id]; !exists {
			err = fmt.Errorf("opcua: sub %d: cannot modify unknown monitored item id: %d", s.id(), id)
			break
		}
	}
	s.itemsMu.Unlock()

	if err != nil {
		return nil, err
	}

	return sendSplit(s.itemChunks(ctx, len(items)), "monitored items to modify",
		func(r *ua.ModifyMonitoredItemsResponse) responseFields[*ua.MonitoredItemModifyResult] {
			return responseFields[*ua.MonitoredItemModifyResult]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.ModifyMonitoredItemsResponse, error) {
			return s.modifyItems(ctx, ts, items[lo:hi])
		}, nil, true)
}

// modifyItems is ModifyMonitoredItems for items within the OperationLimits.
func (s *Subscription) modifyItems(ctx context.Context, ts ua.TimestampsToReturn, items []*ua.MonitoredItemModifyRequest) (*ua.ModifyMonitoredItemsResponse, error) {
	ns := namespacesWith(ctx, s.c, items)

	// The request goes out with the ids the server knows; the caller's
	// requests are not changed.
	onWire := make([]*ua.MonitoredItemModifyRequest, len(items))
	s.itemsMu.Lock()
	for i, item := range items {
		cp := *item
		cp.MonitoredItemID = s.serverItemIDNeedsLock(item.MonitoredItemID)
		onWire[i] = &cp
	}
	s.itemsMu.Unlock()

	req := &ua.ModifyMonitoredItemsRequest{
		SubscriptionID:     s.id(),
		TimestampsToReturn: ts,
		ItemsToModify:      onWire,
	}
	res, err := send[ua.ModifyMonitoredItemsResponse](ctx, s.c, req)
	if err != nil {
		return nil, err
	}

	// update monitored items
	s.itemsMu.Lock()
	for i, res := range res.Results {
		if res.StatusCode != ua.StatusOK {
			continue
		}

		if i >= len(items) {
			break
		}
		id := items[i].MonitoredItemID
		item := s.items[id]
		if item == nil {
			// Unmonitor removed the item while the request was in flight.
			continue
		}
		item.ts = req.TimestampsToReturn
		// The stored request belongs to the caller of Monitor.
		cp := *item.req
		cp.RequestedParameters = req.ItemsToModify[i].RequestedParameters
		item.req = &cp
		item.paramsNS = ns
		item.res.StatusCode = res.StatusCode
		item.res.RevisedSamplingInterval = res.RevisedSamplingInterval
		item.res.RevisedQueueSize = res.RevisedQueueSize
		item.res.FilterResult = res.FilterResult
	}
	s.itemsMu.Unlock()

	return res, nil
}

func (s *Subscription) SetMonitoringMode(ctx context.Context, monitoringMode ua.MonitoringMode, monitoredItemIDs ...uint32) (*ua.SetMonitoringModeResponse, error) {
	stats.Subscription().Add("SetMonitoringMode", 1)
	stats.Subscription().Add("SetMonitoringModeMonitoredItems", int64(len(monitoredItemIDs)))

	var err error
	s.itemsMu.Lock()
	for _, id := range monitoredItemIDs {
		if _, exists := s.items[id]; !exists {
			err = fmt.Errorf("opcua: sub %d: cannot set monitoring mode for unknown monitored item id: %d", s.id(), id)
			break
		}
	}
	s.itemsMu.Unlock()

	if err != nil {
		return nil, err
	}

	return sendSplit(s.itemChunks(ctx, len(monitoredItemIDs)), "monitored items",
		func(r *ua.SetMonitoringModeResponse) responseFields[ua.StatusCode] {
			return responseFields[ua.StatusCode]{&r.ResponseHeader, &r.Results, &r.DiagnosticInfos}
		},
		func(lo, hi int) (*ua.SetMonitoringModeResponse, error) {
			return s.setMonitoringMode(ctx, monitoringMode, monitoredItemIDs[lo:hi])
		}, nil, true)
}

// setMonitoringMode is SetMonitoringMode for items within the
// OperationLimits.
func (s *Subscription) setMonitoringMode(ctx context.Context, monitoringMode ua.MonitoringMode, monitoredItemIDs []uint32) (*ua.SetMonitoringModeResponse, error) {
	req := &ua.SetMonitoringModeRequest{
		SubscriptionID:   s.id(),
		MonitoringMode:   monitoringMode,
		MonitoredItemIDs: s.serverItemIDs(monitoredItemIDs),
	}
	res, err := send[ua.SetMonitoringModeResponse](ctx, s.c, req)
	if err != nil {
		return nil, err
	}

	// Remember the mode: it is part of what the subscription monitors, so an
	// item that was disabled (or set to sampling) must come back that way
	// when the subscription is recreated after a reconnect, not in the mode
	// it was created with. The stored request is copied because it belongs
	// to the caller of Monitor.
	s.itemsMu.Lock()
	for i, id := range monitoredItemIDs {
		if i >= len(res.Results) || res.Results[i] != ua.StatusOK {
			continue
		}
		if item, ok := s.items[id]; ok && item.req != nil && item.req.MonitoringMode != monitoringMode {
			cp := *item.req
			cp.MonitoringMode = monitoringMode
			item.req = &cp
		}
	}
	s.itemsMu.Unlock()

	return res, nil
}

// SetTriggering sends a request to the server to add and/or remove triggering links from a triggering item.
// To add links from a triggering item to an item to report provide the ID(s) returned by Monitor in the `add` argument.
// To remove links from a triggering item to an item to report provide the ID(s) returned by Monitor in the `remove` argument.
func (s *Subscription) SetTriggering(ctx context.Context, triggeringItemID uint32, add, remove []uint32) (*ua.SetTriggeringResponse, error) {
	stats.Subscription().Add("SetTriggering", 1)

	return s.setTriggering(ctx, triggeringItemID, add, remove, func(add, remove []uint32, res *ua.SetTriggeringResponse) {
		s.rememberTriggering(triggeringItemID, add, remove, res)
	})
}

// rememberTriggering records the links a SetTriggering response confirms,
// so that a recreation of the subscription creates them again. "The list of
// linksToRemove is processed before the linksToAdd" (Part 4 §5.13.5.2). A
// link to remove is forgotten when the server removed it or reports
// Bad_MonitoredItemIdInvalid, the result for a link that does not exist; a
// link to add is remembered when the server created it.
func (s *Subscription) rememberTriggering(trigger uint32, add, remove []uint32, res *ua.SetTriggeringResponse) {
	s.itemsMu.Lock()
	defer s.itemsMu.Unlock()
	if _, ok := s.items[trigger]; !ok {
		return
	}
	links := s.triggers[trigger]
	for i, id := range remove {
		if i < len(res.RemoveResults) && (res.RemoveResults[i] == ua.StatusOK || res.RemoveResults[i] == ua.StatusBadMonitoredItemIDInvalid) {
			delete(links, id)
		}
	}
	for i, id := range add {
		if i >= len(res.AddResults) || res.AddResults[i] != ua.StatusOK {
			continue
		}
		if _, ok := s.items[id]; !ok {
			continue
		}
		if links == nil {
			links = make(map[uint32]struct{})
		}
		links[id] = struct{}{}
	}
	if len(links) == 0 {
		delete(s.triggers, trigger)
		return
	}
	if s.triggers == nil {
		s.triggers = make(map[uint32]map[uint32]struct{})
	}
	s.triggers[trigger] = links
}

// SetPublishingMode enables or disables publishing of notification messages for this subscription.
//
// Part 4, Section 5.14.4.
func (s *Subscription) SetPublishingMode(ctx context.Context, publishingEnabled bool) (*ua.SetPublishingModeResponse, error) {
	stats.Subscription().Add("SetPublishingMode", 1)

	if err := s.modeGate.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.modeGate.release()
	req := &ua.SetPublishingModeRequest{
		PublishingEnabled: publishingEnabled,
		SubscriptionIDs:   []uint32{s.id()},
	}

	res, err := send[ua.SetPublishingModeResponse](ctx, s.c, req)
	if err != nil {
		return nil, err
	}
	if len(res.Results) > 0 && res.Results[0] == ua.StatusOK {
		s.setPublishingEnabled(req.SubscriptionIDs[0], publishingEnabled)
	}
	return res, nil
}

// setPublishingEnabled records the publishing mode the server confirmed for
// the subscription id: the application wants it, and a recreation creates
// the subscription with it. While the delivery of the subscription is
// suspended, the mode is set back to disabled.
func (s *Subscription) setPublishingEnabled(id uint32, enabled bool) {
	s.paramsMu.Lock()
	s.publishingDisabled = !enabled
	if id == s.id() {
		s.appliedID, s.appliedEnabled = id, enabled
	}
	s.paramsMu.Unlock()
	s.applyPublishingMode()
}

// publishingWantedLocked returns the publishing mode the subscription should
// have on the server: the one of the application, disabled while its
// delivery is suspended. paramsMu is held.
func (s *Subscription) publishingWantedLocked() bool {
	return !s.publishingDisabled && !s.delivery.suspended.Load()
}

// applyPublishingMode makes the server subscription have the publishing
// mode wanted, on a goroutine of its own, unless it has it or one is under
// way. It never blocks.
func (s *Subscription) applyPublishingMode() {
	s.paramsMu.Lock()
	defer s.paramsMu.Unlock()
	if s.modeRunning || s.modeAppliedLocked() || s.stopped() {
		return
	}
	s.modeRunning = true
	go s.reconcilePublishingMode()
}

// modeAppliedLocked reports whether the mode wanted was applied to the
// server subscription the client knows now. paramsMu is held.
func (s *Subscription) modeAppliedLocked() bool {
	return s.appliedID == s.id() && s.appliedEnabled == s.publishingWantedLocked()
}

// stopped reports whether the subscription was cancelled, by the
// application or because its delivery ended: its mode no longer matters.
func (s *Subscription) stopped() bool {
	select {
	case <-s.cancelled:
		return true
	default:
		return false
	}
}

// The back-off of reconcilePublishingMode after a request failed.
const (
	modeRetryMin = 100 * time.Millisecond
	modeRetryMax = 10 * time.Second
)

// reconcilePublishingMode sends SetPublishingMode until the server
// subscription has the mode wanted, one request at a time with those of the
// application (modeGate). A result for a server subscription that was
// recreated meanwhile is discarded, and the mode applied to the new one. A
// request that fails is logged and tried again after a back-off, until the
// mode is applied, the subscription is cancelled or the client closed.
func (s *Subscription) reconcilePublishingMode() {
	wait := modeRetryMin
	for {
		ctx, cancel := context.WithTimeout(s.c.mctx, s.c.cfg.sechan.RequestTimeout)
		err := s.modeGate.acquire(ctx)
		var want bool
		var id uint32
		if err == nil {
			s.paramsMu.Lock()
			if s.modeAppliedLocked() || s.stopped() {
				s.modeRunning = false
				s.paramsMu.Unlock()
				s.modeGate.release()
				cancel()
				return
			}
			want, id = s.publishingWantedLocked(), s.id()
			s.paramsMu.Unlock()
			err = s.sendPublishingMode(ctx, id, want)
			if err == nil {
				s.paramsMu.Lock()
				if id == s.id() {
					s.appliedID, s.appliedEnabled = id, want
				}
				s.paramsMu.Unlock()
			}
			s.modeGate.release()
		}
		cancel()
		if err == nil {
			wait = modeRetryMin
			continue
		}
		s.c.cfg.logger.Warn("setting the publishing mode of a subscription failed, trying again", "sub_id", id, "enabled", want, "error", err, "retry_in", wait)
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-s.c.mctx.Done():
		case <-s.cancelled:
		}
		t.Stop()
		if s.c.mctx.Err() != nil || s.stopped() {
			s.paramsMu.Lock()
			s.modeRunning = false
			s.paramsMu.Unlock()
			return
		}
		wait = min(2*wait, modeRetryMax)
	}
}

// sendPublishingMode sets the publishing mode of the server subscription
// id.
func (s *Subscription) sendPublishingMode(ctx context.Context, id uint32, enabled bool) error {
	stats.Subscription().Add("SetPublishingMode", 1)
	res, err := send[ua.SetPublishingModeResponse](ctx, s.c, &ua.SetPublishingModeRequest{PublishingEnabled: enabled, SubscriptionIDs: []uint32{id}})
	switch {
	case err != nil:
		return err
	case len(res.Results) != 1:
		return fmt.Errorf("opcua: SetPublishingMode returned %d results for 1 subscription: %w", len(res.Results), ua.StatusBadUnexpectedError)
	case res.Results[0] != ua.StatusOK:
		return res.Results[0]
	}
	return nil
}

func (s *Subscription) publishTimeout() time.Duration {
	s.paramsMu.Lock()
	timeout := time.Duration(s.RevisedMaxKeepAliveCount) * s.RevisedPublishingInterval // expected keepalive interval
	s.paramsMu.Unlock()
	if timeout > uasc.MaxTimeout {
		return uasc.MaxTimeout
	}
	if timeout < s.c.cfg.sechan.RequestTimeout {
		return s.c.cfg.sechan.RequestTimeout
	}
	return timeout
}

// notify queues the notifications of one NotificationMessage for the
// consumer. It never blocks.
func (s *Subscription) notify(items []*PublishNotificationData) {
	s.delivery.push(items)
}

// notifyError queues the error notification data for the consumer. It
// never blocks: with DeliveryBlock one error at a time waits, in place of
// one that still waits, which is dropped and counted
// (DeliveryStats.Dropped); with a policy that drops it is queued like any
// notification.
func (s *Subscription) notifyError(data *PublishNotificationData) {
	s.delivery.pushError(data)
}

// Stats returns a diagnostic struct with metadata about the current subscription.
//
// This reads the full SubscriptionDiagnosticsArray from the server and filters
// by SubscriptionID. A future optimisation could browse for the specific
// diagnostics node (e.g. i=2290/<subscription-guid>) and cache its NodeID,
// but the current approach works with all servers regardless of how they
// structure the diagnostics address space.
func (s *Subscription) Stats(ctx context.Context) (*ua.SubscriptionDiagnosticsDataType, error) {
	node := s.c.Node(ua.NewNumericNodeID(0, id.ServerServerDiagnosticsSubscriptionDiagnosticsArray))
	v, err := node.Value(ctx)
	if err != nil {
		return nil, err
	}

	if v == nil {
		return nil, fmt.Errorf("%w: sub=%d", errors.ErrEmptyResponse, s.id())
	}

	eos, ok := v.Value().([]*ua.ExtensionObject)
	if !ok {
		return nil, fmt.Errorf("%w: sub=%d nodeID=%s got=%T", errors.ErrInvalidResponseType, s.id(), node.String(), v.Value())
	}

	for _, eo := range eos {
		stat, ok := eo.Value.(*ua.SubscriptionDiagnosticsDataType)
		if !ok {
			continue
		}

		if stat.SubscriptionID == s.id() {
			return stat, nil
		}
	}

	return nil, fmt.Errorf("%w: sub=%d", errors.ErrSubscriptionNotFound, s.id())
}

func (p *SubscriptionParameters) setDefaults() {
	if p.MaxNotificationsPerPublish == 0 {
		p.MaxNotificationsPerPublish = DefaultSubscriptionMaxNotificationsPerPublish
	}
	if p.LifetimeCount == 0 {
		p.LifetimeCount = DefaultSubscriptionLifetimeCount
	}
	if p.MaxKeepAliveCount == 0 {
		p.MaxKeepAliveCount = DefaultSubscriptionMaxKeepAliveCount
	}
	if p.Interval == 0 {
		p.Interval = DefaultSubscriptionInterval
	}
	if p.Priority == 0 {
		// DefaultSubscriptionPriority is 0 at the time of writing, so this redundant assignment is
		// made only to allow for a one-liner change of default priority should a need arise
		// and to explicitly expose the default priority as a constant
		p.Priority = DefaultSubscriptionPriority
	}
}

// recreateDelete is called by the client when it is trying to
// recreate an existing subscription. This function deletes the
// existing subscription from the server.
func (s *Subscription) recreateDelete(ctx context.Context) error { //nolint:unparam
	req := &ua.DeleteSubscriptionsRequest{
		SubscriptionIDs: []uint32{s.id()},
	}
	if _, err := send[ua.DeleteSubscriptionsResponse](ctx, s.c, req); err != nil {
		s.c.cfg.logger.Debug("recreateDelete: delete failed (continuing anyway)", "sub_id", s.id(), "error", err)
	}
	s.c.cfg.logger.Debug("recreateDelete: subscription deleted", "sub_id", s.id())
	return nil
}

// recreateCreate is called by the client when it is trying to
// recreate an existing subscription. This function creates a
// new subscription with the same parameters as the previous one.
func (s *Subscription) recreateCreate(ctx context.Context) error {
	s.paramsMu.Lock()
	params := s.params
	publishingEnabled := s.publishingWantedLocked()
	s.paramsMu.Unlock()

	// The subscription comes back in the publishing mode the caller left
	// it in (SetPublishingMode), not enabled, and disabled while its
	// delivery is suspended.
	req := &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: float64(params.Interval / time.Millisecond),
		RequestedLifetimeCount:      params.LifetimeCount,
		RequestedMaxKeepAliveCount:  params.MaxKeepAliveCount,
		PublishingEnabled:           publishingEnabled,
		MaxNotificationsPerPublish:  params.MaxNotificationsPerPublish,
		Priority:                    params.Priority,
	}
	res, in, err := s.c.createSubscription(ctx, req)
	if err != nil {
		s.c.cfg.logger.Debug("recreateCreate: failed to recreate subscription", "sub_id", s.id())
		return err
	}
	// Redundant: send[T]() already checks ServiceResult via SecureChannel.Receive().
	// Kept as defense-in-depth.
	if status := res.ResponseHeader.ServiceResult; status != ua.StatusOK {
		return status
	}
	s.c.cfg.logger.Debug("recreateCreate: recreated subscription", "sub_id", s.id(), "new_sub_id", res.SubscriptionID)

	s.setID(res.SubscriptionID)
	s.paramsMu.Lock()
	s.appliedID, s.appliedEnabled = res.SubscriptionID, publishingEnabled
	s.RevisedPublishingInterval = time.Duration(res.RevisedPublishingInterval) * time.Millisecond
	s.RevisedLifetimeCount = res.RevisedLifetimeCount
	s.RevisedMaxKeepAliveCount = res.RevisedMaxKeepAliveCount
	s.paramsMu.Unlock()
	s.lastSeq = 0
	s.nextSeq = 1

	s.c.subMux.Lock()
	if f := s.c.beforeRegister; f != nil {
		f()
	}
	s.outForRecreate = false
	if s.cancelRequested {
		// Cancel ran meanwhile: it found nothing to forget, so the new
		// subscription is deleted here, also when the recreation itself
		// is being given up.
		s.c.subMux.Unlock()
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.c.cfg.sechan.RequestTimeout)
		defer cancel()
		_ = s.delete(dctx, res.SubscriptionID)
		return errRecreationCancelled
	}
	err = s.c.registerSubscriptionNeedsSubMuxLock(s, in)
	if err == nil {
		stats.Subscription().Add("Count", 1)
		s.c.updatePublishTimeoutNeedsSubMuxLock()
	}
	s.c.subMux.Unlock()
	if err != nil {
		return err
	}
	s.c.cfg.logger.Debug("recreateCreate: subscription registered", "sub_id", s.id())

	// SetPublishingMode or the delivery may have changed the mode wanted
	// while the request was under way: the recreated subscription gets it.
	s.applyPublishingMode()

	s.itemsMu.Lock()
	previous := s.items
	s.recreating = previous
	wanted := maps.Clone(previous)
	s.items = make(map[uint32]*monitoredItem, len(previous))
	s.itemsMu.Unlock()

	// If the monitored items cannot all be created, keep the complete list
	// of what the subscription is supposed to monitor: the next recovery
	// recreates the subscription from it. Dropping the list here would turn
	// one failed attempt into a subscription that never delivers again.
	restored := false
	defer func() {
		s.itemsMu.Lock()
		defer s.itemsMu.Unlock()
		s.recreating = nil
		if !restored {
			s.items = previous
		}
	}()

	items, err := s.remapped(ctx, wanted)
	if err != nil {
		s.c.cfg.logger.Debug("recreateCreate: failed to map monitored items", "sub_id", s.id(), "error", err)
		return err
	}

	// Sort by timestamp to return
	itemsByTimestamps := make(map[ua.TimestampsToReturn][]*ua.MonitoredItemCreateRequest)
	// idsByTimestamps holds, in the same order, the ids the caller knows the
	// items by. They are kept: only the server's ids change.
	idsByTimestamps := make(map[ua.TimestampsToReturn][]uint32)
	for id, mi := range items {
		itemsByTimestamps[mi.ts] = append(itemsByTimestamps[mi.ts], mi.req)
		idsByTimestamps[mi.ts] = append(idsByTimestamps[mi.ts], id)
	}

	for ts, reqs := range itemsByTimestamps {
		res, err := s.createItems(ctx, s.id(), ts, reqs, nil)
		if err != nil {
			s.c.cfg.logger.Debug("recreateCreate: failed to create monitored items", "sub_id", s.id(), "error", err)
			return err
		}

		if len(res.Results) != len(reqs) {
			return fmt.Errorf("opcua: %d results for %d monitored items: %w", len(res.Results), len(reqs), ua.StatusBadUnknownResponse)
		}
		for _, result := range res.Results {
			if result == nil {
				return ua.StatusBadUnknownResponse
			}
			if status := result.StatusCode; status != ua.StatusOK {
				return status
			}
		}

		ids := idsByTimestamps[ts]
		s.itemsMu.Lock()
		for i, item := range reqs {
			result := res.Results[i]
			serverID := result.MonitoredItemID
			result.MonitoredItemID = ids[i]
			s.items[ids[i]] = &monitoredItem{
				req:      item,
				res:      result,
				ts:       ts,
				serverID: serverID,
				itemNS:   items[ids[i]].itemNS,
				paramsNS: items[ids[i]].paramsNS,
			}
		}
		s.itemsMu.Unlock()
	}
	s.c.cfg.logger.Debug("recreateCreate: subscription successfully recreated", "sub_id", s.id())

	restored = true
	return nil
}

// restoreTriggering creates the triggering links of the subscription again
// after recreateCreate gave its monitored items new server ids: the new
// subscription on the server has none (Part 4 §5.13.5). It sends one
// SetTriggering request per triggering item, with the items' current server
// ids. The links stay recorded whether or not the server accepts them, so a
// later recreation tries again. It returns the links the server did not
// create, nil when all were.
func (s *Subscription) restoreTriggering(ctx context.Context) error {
	type link struct {
		trigger uint32
		reports []uint32
	}
	var todo []link
	s.itemsMu.Lock()
	for _, trigger := range slices.Sorted(maps.Keys(s.triggers)) {
		if _, ok := s.items[trigger]; !ok {
			continue
		}
		l := link{trigger: trigger}
		for _, id := range slices.Sorted(maps.Keys(s.triggers[trigger])) {
			if _, ok := s.items[id]; ok {
				l.reports = append(l.reports, id)
			}
		}
		if len(l.reports) > 0 {
			todo = append(todo, l)
		}
	}
	s.itemsMu.Unlock()

	var errs []error
	for _, l := range todo {
		res, err := s.setTriggering(ctx, l.trigger, l.reports, nil, nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("triggering item %d: %w", l.trigger, err))
			continue
		}
		for i, id := range l.reports {
			st := ua.StatusBadUnknownResponse
			if i < len(res.AddResults) {
				st = res.AddResults[i]
			}
			if st != ua.StatusOK {
				errs = append(errs, fmt.Errorf("triggering item %d, item to report %d: %w", l.trigger, id, st))
			}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	err := stderrors.Join(errs...)
	s.c.cfg.logger.Warn("recreated subscription is missing triggering links", "sub_id", s.id(), "error", err)
	return err
}
