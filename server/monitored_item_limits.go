// SPDX-License-Identifier: MIT

package server

import (
	"math"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The defaults of the monitored item limits.
const (
	defaultMaxMonitoredItems                       = 100_000
	defaultMaxMonitoredItemsPerSession             = 20_000
	defaultMaxMonitoredItemsPerSubscription        = 10_000
	defaultEventQueueSize                   uint32 = 1000
	maxEventQueueSize                       uint32 = 10_000
	// maxQueuedEventFields is how many event fields the queue of one event
	// item holds: a QueueSize is revised to as many events of its
	// SelectClauses, those that fill the default QueueSize at least.
	maxQueuedEventFields = 1 << 20
	// triggeringLinksPerItem is the default of
	// WithMaxTriggeringLinksPerSubscription, in links per monitored item that
	// WithMaxMonitoredItemsPerSubscription allows.
	triggeringLinksPerItem = 4
	// triggeringLinkBytes is about how many bytes of memory a triggering
	// link takes, as WithMaxQueuedBytes counts it: a link is an entry of the
	// links of its triggering item, from about 12 bytes with many links of
	// one item to about 34 with four of each (measured on darwin/arm64 with
	// go1.27), and the first link of an item allocates the set (about 130).
	triggeringLinkBytes = 32
)

// WithMaxMonitoredItems sets how many monitored items the server keeps at a
// time over all subscriptions. CreateMonitoredItems answers
// Bad_TooManyMonitoredItems for the items beyond it (Part 4 §5.13.2). The
// limit is published as ServerCapabilities.MaxMonitoredItems (Part 5
// §6.3.2). The clients of one source have a share of it
// (WithMaxMonitoredItemsPerSource).
//
// The default is 100000. Zero or a negative value selects the default.
func WithMaxMonitoredItems(n int) Option {
	return func(s *serverConfig) error {
		s.maxMonitoredItems = n
		return nil
	}
}

// WithMaxMonitoredItemsPerSubscription sets how many monitored items one
// subscription may have. CreateMonitoredItems answers
// Bad_TooManyMonitoredItems for the items beyond it (Part 4 §5.13.2). The
// limit is published as ServerCapabilities.MaxMonitoredItemsPerSubscription
// (Part 5 §6.3.2).
//
// The default is 10000. Zero or a negative value selects the default.
func WithMaxMonitoredItemsPerSubscription(n int) Option {
	return func(s *serverConfig) error {
		s.maxMonitoredItemsPerSubscription = n
		return nil
	}
}

// WithMaxMonitoredItemsPerSession sets how many monitored items the
// subscriptions of one session may have together. CreateMonitoredItems
// answers Bad_TooManyMonitoredItems for the items beyond it (Part 4
// §5.13.2). The spec defines no ServerCapabilities variable for this limit.
//
// The default is 20000. Zero or a negative value selects the default.
func WithMaxMonitoredItemsPerSession(n int) Option {
	return func(s *serverConfig) error {
		s.maxMonitoredItemsPerSession = n
		return nil
	}
}

// WithMaxTriggeringLinksPerSubscription sets how many triggering links the
// monitored items of one subscription may have together (SetTriggering, Part
// 4 §5.13.1.6 and §5.13.5). A link is one item to report of one triggering
// item. A SetTriggering request after which the subscription would have more
// links than that is refused as a whole with Bad_TooManyOperations (Part 4
// §5.13.5.3, Table 73) and changes nothing; removing links, and deleting
// monitored items, which deletes their links and the links to them, makes
// room again. The links also count towards WithMaxQueuedBytes, about 32
// bytes each. The spec defines no ServerCapabilities variable for this
// limit.
//
// The default is four links per monitored item that
// WithMaxMonitoredItemsPerSubscription allows: 40000 with its default. Zero
// or a negative value selects the default.
func WithMaxTriggeringLinksPerSubscription(n int) Option {
	return func(s *serverConfig) error {
		s.maxTriggeringLinksPerSub = n
		return nil
	}
}

// triggeringLinksPerSubscriptionLimit returns the limit of
// WithMaxTriggeringLinksPerSubscription.
func (s *serverConfig) triggeringLinksPerSubscriptionLimit() int {
	def := math.MaxInt
	if items := s.monitoredItemsPerSubscriptionLimit(); items <= math.MaxInt/triggeringLinksPerItem {
		def = items * triggeringLinksPerItem
	}
	return limitOrDefault(s.maxTriggeringLinksPerSub, def)
}

func (s *serverConfig) monitoredItemLimit() int {
	return limitOrDefault(s.maxMonitoredItems, defaultMaxMonitoredItems)
}

func (s *serverConfig) monitoredItemsPerSubscriptionLimit() int {
	return limitOrDefault(s.maxMonitoredItemsPerSubscription, defaultMaxMonitoredItemsPerSubscription)
}

func (s *serverConfig) monitoredItemsPerSessionLimit() int {
	return limitOrDefault(s.maxMonitoredItemsPerSession, defaultMaxMonitoredItemsPerSession)
}

// bindMonitoredItemCapabilities serves the monitored item limits from their
// ServerCapabilities variables (Part 5 §6.3.2).
func (s *Server) bindMonitoredItemCapabilities() {
	for _, c := range []struct {
		nodeID uint32
		limit  func() int
	}{
		{id.ServerServerCapabilitiesMaxMonitoredItems, s.cfg.monitoredItemLimit},
		{id.ServerServerCapabilitiesMaxMonitoredItemsPerSubscription, s.cfg.monitoredItemsPerSubscriptionLimit},
	} {
		n := s.ownNode(c.nodeID)
		if n == nil {
			continue
		}
		limit := c.limit
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue { return DataValueFromValue(capabilityValue(limit())) }, n.appVal)
		n.mu.Unlock()
	}
}

// itemCounts are the numbers of monitored items CreateMonitoredItems checks
// against the limits.
type itemCounts struct {
	total, session, subscription, source int
}

// itemCountsLocked counts the monitored items of the server, of the
// subscriptions of sess, of those of its source and of subscription subID. Caller must hold s.Mu.
func (s *MonitoredItemService) itemCountsLocked(sess *session, subID uint32) itemCounts {
	c := itemCounts{total: len(s.Items), subscription: len(s.Subs[subID])}
	ss := s.SubService
	ss.Mu.Lock()
	subs := make([]*Subscription, 0, len(ss.Subs))
	for _, sub := range ss.Subs {
		subs = append(subs, sub)
	}
	ss.Mu.Unlock()
	for _, sub := range subs {
		if sub.ownedBy(sess) {
			c.session += len(s.Subs[sub.ID])
		}
		if owner, _ := sub.sessionChannel(); owner != nil && owner.source == sess.source {
			c.source += len(s.Subs[sub.ID])
		}
	}
	return c
}

// full reports whether one more item would exceed a limit of cfg.
func (c itemCounts) full(cfg *serverConfig) bool {
	return c.total >= cfg.monitoredItemLimit() ||
		c.session >= cfg.monitoredItemsPerSessionLimit() ||
		c.subscription >= cfg.monitoredItemsPerSubscriptionLimit()
}

// sourceFull reports whether one more item would exceed the share of the
// source.
func (c itemCounts) sourceFull(cfg *serverConfig) bool {
	return c.source >= cfg.monitoredItemsPerSourceLimit()
}

// eventQueueLimit returns the largest QueueSize of an event item with the
// number of SelectClauses given.
func eventQueueLimit(clauses int) uint32 {
	return uint32(maxQueuedEventFields / max(clauses, 1))
}

// eventQueueLimit is the largest QueueSize of an event item of sub, whose
// queues are larger if sub is durable and the application made them so
// (DurableSubscriptions.MaxQueueSize).
func (s *serverConfig) eventQueueLimit(sub *Subscription, clauses int) uint32 {
	limit := eventQueueLimit(clauses)
	if factor := s.durable.maxQueueSize() / maxEventQueueSize; factor > 1 && sub.durable.Load() {
		limit = uint32(min(uint64(limit)*uint64(factor), math.MaxUint32))
	}
	return limit
}

// reviseEventQueueSize revises the QueueSize of an event item. Zero selects
// the default event queue size of the server (Part 4 §7.21
// MonitoringParameters); the size is at most maxEventQueueSize.
func reviseEventQueueSize(requested uint32) uint32 {
	if requested == 0 {
		return defaultEventQueueSize
	}
	if requested > maxEventQueueSize {
		return maxEventQueueSize
	}
	return requested
}
