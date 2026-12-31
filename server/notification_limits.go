// SPDX-License-Identifier: MIT

package server

import (
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// maxNotificationBytes is about how many bytes the notifications of one
// NotificationMessage have together; what is left goes into the next one
// (MoreNotifications). A client that takes less (MaxMessageSize and
// MaxChunkCount of its Hello, MaxResponseMessageSize of its session) gets
// less. A notification larger than that is in a message of its own. It is a
// limit of this library.
const maxNotificationBytes = 1 << 20

// messageLimits are the limits of the bytes of a NotificationMessage, zero for
// none.
type messageLimits struct {
	// total is how many its notifications have together.
	total int
	// event is how many one event has: the fields of a larger one that do not
	// fit are Bad_ResponseTooLarge.
	event int
}

// limitsFor returns the limits for a client that takes responses of size bytes,
// 0 if it does not say. The response has more than the notifications.
func limitsFor(size int, json bool) messageLimits {
	if size == 0 {
		// What an application of this module takes that does not say.
		size = uacp.DefaultMaxMessageSize
	}
	size -= min(size/4, 16<<10)
	if json {
		// Numbers and timestamps are longer as text.
		size /= 8
	}
	return messageLimits{total: min(size, maxNotificationBytes), event: size}
}

// messageLimits returns the limits of a message to sess on sc.
func (s *Subscription) messageLimits(sess *session, sc *uasc.SecureChannel) messageLimits {
	limit := int(sess.maxResponse)
	if w := s.srv.srv.channelWriter(sc); w != nil && w.conn != nil {
		// A chunk is not the body alone.
		chunks := int64(w.conn.PeerMaxChunkCount()) * int64(w.conn.SendBufSize()) / 4 * 3
		for _, n := range []int64{int64(w.conn.PeerMaxMessageSize()), chunks} {
			if n > 0 && (limit == 0 || n < int64(limit)) {
				limit = int(n)
			}
		}
	}
	l := limitsFor(limit, sc.IsJSON() || sc.IsWebSocketJSON())
	if s.pool().usedUp() {
		// The memory budget of the subscriptions is used up (queue_pool.go):
		// the message, which the session keeps until it is acknowledged,
		// takes less. MaxNotificationsPerPublish is "the maximum number of
		// notifications that the Client wishes to receive in a single Publish
		// response" (Part 4 §5.14.2.2); the rest follow with moreNotifications
		// TRUE, "the number of Notifications that were ready to be sent could
		// not be sent in a single response" (§5.14.5.2).
		l.total = min(l.total, pressureMessageBytes)
	}
	return l
}

// add returns the bytes of a message of used bytes with n more, -1 if they do
// not fit. The first always do.
func (l messageLimits) add(used, n int) int {
	if l.total > 0 && used > 0 && used+n > l.total {
		return -1
	}
	return used + n
}

// fit returns ef with Bad_ResponseTooLarge for the largest fields if it is
// larger than an event may be.
func (l messageLimits) fit(ef *ua.EventFieldList) *ua.EventFieldList {
	size := eventSize(ef)
	if l.event == 0 || size <= l.event {
		return ef
	}
	cp := *ef
	cp.EventFields = slices.Clone(ef.EventFields)
	order := make([]int, len(cp.EventFields))
	sizes := make([]int, len(cp.EventFields))
	for i, f := range cp.EventFields {
		order[i], sizes[i] = i, variantSize(f)
	}
	slices.SortStableFunc(order, func(a, b int) int { return sizes[b] - sizes[a] })
	refused := ua.MustVariant(ua.StatusBadResponseTooLarge)
	for _, i := range order {
		if size <= l.event {
			break
		}
		cp.EventFields[i] = refused
		size -= sizes[i] - variantSize(refused)
	}
	return &cp
}

// eventSize is about how many bytes ef has in the binary encoding.
func eventSize(ef *ua.EventFieldList) int {
	n := 8
	for _, f := range ef.EventFields {
		n += variantSize(f)
	}
	return n
}

// minNotificationSize is the least of notificationSize: the ClientHandle, the
// StatusCode and the timestamps.
const minNotificationSize = 32

// notificationSize is about how many bytes n has in the binary encoding.
func notificationSize(n *ua.MonitoredItemNotification) int {
	size := minNotificationSize
	if n.Value != nil {
		size += variantSize(n.Value.Value)
	}
	return size
}

// notificationsSize is the size of ns.
func notificationsSize(ns []*ua.MonitoredItemNotification) int {
	n := 0
	for _, x := range ns {
		n += notificationSize(x)
	}
	return n
}
