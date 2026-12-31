// SPDX-License-Identifier: MIT

package server

import (
	"sync"
	"sync/atomic"
)

// The queue memory of all subscriptions together (WithMaxQueuedBytes): the
// queues of their items, the values those compare with or aggregate, the
// memory of the items themselves, and the NotificationMessages they keep for
// Republish. A subscription keeps what it holds when its session ends, until
// its lifetime expires or a client transfers it (Part 4 §5.14.1.1), so the
// memory of such a subscription stays counted.
//
// What the server has accepted it keeps: a retransmission queue keeps its
// messages (Part 4 §5.14.1.1), and a subscription whose session ended lives
// its lifetime. The budget is kept where something new is accepted instead:
//
//   - A queue of an item overflows, as a full one does, when the budget has
//     no room for a notification.
//   - CreateSubscription, and each item of CreateMonitoredItems, is
//     Bad_OutOfMemory, "Not enough memory to complete the operation" (Part 4
//     §7.38.2, Table 178, which "may also be used as operation level result
//     code"), while the budget is used up.
//   - While it is used up, a NotificationMessage takes at most
//     pressureMessageBytes of notifications; the others stay queued for the
//     next one (MoreNotifications).
//
// Each subscription has a share of the budget of its own, poolFloorShare of
// it divided by WithMaxSubscriptions, which its queues may always use: one
// party that uses up the rest leaves every subscription that share. Of the
// rest the subscriptions of one source take at most
// WithMaxQueuedBytesPerSource: the budget is used up for them then, and not for
// others.

// defaultMaxQueuedBytes is the default of WithMaxQueuedBytes: more than the
// 100000 monitored items that WithMaxMonitoredItems allows by default take
// with full queues of numbers, about 1.7 GiB as this budget counts it
// (TestDefaultMaxQueuedBytes).
const defaultMaxQueuedBytes = 3 << 30

// poolFloorShare is the part of the budget that is the shares of the
// subscriptions: 1/16.
const poolFloorShare = 16

// poolBytesPerField is how many bytes the budget counts for a field of the
// queue budget of the sessions (event_budget.go): a queued number, two fields,
// takes about 155 bytes.
const poolBytesPerField = 80

// monitoredItemBytes is about how many bytes of memory a monitored item takes
// beside its queue.
const monitoredItemBytes = 2560

// pressureMessageBytes is how many bytes of notifications a NotificationMessage
// has at most while the budget is used up. A notification larger than that is
// in a message of its own.
const pressureMessageBytes = 64 << 10

// WithMaxQueuedBytes sets about how many bytes the subscriptions of the server
// hold together: the queues of their monitored items, the values those compare
// with or aggregate, the items themselves, and the NotificationMessages kept
// for Republish, also of subscriptions whose session has ended.
//
// Beyond it the queues of the items overflow as full ones do, CreateSubscription
// and the items of CreateMonitoredItems are Bad_OutOfMemory, and
// NotificationMessages are smaller (64 KiB of notifications). Messages kept for
// Republish and subscriptions whose session ended are kept as before. Each
// subscription may always use 1/16 of it divided by WithMaxSubscriptions.
//
// The default is 3 GiB. Zero or a negative value selects the default.
func WithMaxQueuedBytes(n int64) Option {
	return func(s *serverConfig) error {
		s.maxQueuedBytes = n
		return nil
	}
}

// queuedBytesLimit returns the budget of WithMaxQueuedBytes.
func (s *serverConfig) queuedBytesLimit() int64 {
	if s.maxQueuedBytes <= 0 {
		return defaultMaxQueuedBytes
	}
	return s.maxQueuedBytes
}

// queuePool is the budget of WithMaxQueuedBytes. Each subscription holds a
// part of it (Subscription.poolBytes); what a subscription holds beyond its
// floor is shared. The counters are atomic: a check and the charge that
// follows it are not one step, so the subscriptions that charge at once may
// exceed the budget by what they charge.
type queuePool struct {
	// floor is the share of each subscription, sharedLimit what the shares
	// leave of the budget.
	floor, sharedLimit int64
	// shared is what the subscriptions hold beyond their floors, total
	// what they hold.
	shared, total atomic.Int64

	// sourceLimit is what the subscriptions of one source may hold of the
	// shared part, 0 for no such limit.
	sourceLimit int64
	// mu guards sources, the sources of the subscriptions of the server.
	mu      sync.Mutex
	sources map[string]*poolSource
}

// poolSource is what the subscriptions of one source hold of the shared part
// of the budget.
type poolSource struct {
	name   string
	shared atomic.Int64
	// subs is how many subscriptions count for it, guarded by queuePool.mu.
	subs int
}

// newServerQueuePool returns the budget of a server with cfg.
func newServerQueuePool(cfg *serverConfig) *queuePool {
	p := newQueuePool(cfg.queuedBytesLimit(), cfg.subscriptionLimit())
	if share := cfg.queuedBytesPerSource(); share < cfg.queuedBytesLimit() {
		p.sourceLimit = share
	}
	return p
}

// join returns what the subscriptions of source name hold, with one more
// subscription, which leave ends.
func (p *queuePool) join(name string) *poolSource {
	p.mu.Lock()
	defer p.mu.Unlock()
	src := p.sources[name]
	if src == nil {
		src = &poolSource{name: name}
		if p.sources == nil {
			p.sources = make(map[string]*poolSource)
		}
		p.sources[name] = src
	}
	src.subs++
	return src
}

// leave ends join for one subscription.
func (p *queuePool) leave(src *poolSource) {
	if src == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if src.subs--; src.subs == 0 {
		delete(p.sources, src.name)
	}
}

// sourceUsedUp reports whether the subscriptions of source name have used up
// their share.
func (p *queuePool) sourceUsedUp(name string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.usedUpBy(p.sources[name])
}

// usedUpBy reports whether src, which may be nil, has used up its share.
func (p *queuePool) usedUpBy(src *poolSource) bool {
	return p != nil && src != nil && p.sourceLimit > 0 && src.shared.Load() >= p.sourceLimit
}

// newQueuePool returns the budget of a server with limit bytes and at most
// subs subscriptions.
func newQueuePool(limit int64, subs int) *queuePool {
	floor := limit / poolFloorShare / int64(max(subs, 1))
	return &queuePool{floor: floor, sharedLimit: limit - floor*int64(max(subs, 1))}
}

// over is what a subscription that holds held has of the shared part.
func (p *queuePool) over(held int64) int64 {
	return max(0, held-p.floor)
}

// fits reports whether a subscription that holds held may take n more.
func (p *queuePool) fits(held, n int64) bool {
	more := p.over(held+n) - p.over(held)
	return more <= 0 || p.shared.Load()+more <= p.sharedLimit
}

// usedUp reports whether the shared part of the budget is used up.
func (p *queuePool) usedUp() bool {
	return p != nil && p.shared.Load() >= p.sharedLimit
}

// charge adds n, which may be negative, to what held counts, and to the pool.
// It returns what it added to the shared part.
func (p *queuePool) charge(held *atomic.Int64, n int64) int64 {
	if n == 0 {
		return 0
	}
	now := held.Add(n)
	shared := p.over(now) - p.over(now-n)
	if shared != 0 {
		p.shared.Add(shared)
	}
	p.total.Add(n)
	return shared
}

// pool returns the budget of the subscription's server, nil without one.
func (s *Subscription) pool() *queuePool {
	if s == nil || s.srv == nil || s.srv.srv == nil {
		return nil
	}
	return s.srv.srv.qpool
}

// poolCharge adds n bytes, which may be negative, to what the subscription
// holds of the budget.
func (s *Subscription) poolCharge(n int64) {
	p := s.pool()
	if p == nil || n == 0 {
		return
	}
	s.poolMu.Lock()
	defer s.poolMu.Unlock()
	shared := p.charge(&s.poolBytes, n)
	if src := s.poolSource.Load(); src != nil && shared != 0 {
		src.shared.Add(shared)
	}
}

// poolFits reports whether the subscription may hold n bytes more.
func (s *Subscription) poolFits(n int64) bool {
	p := s.pool()
	if p == nil {
		return true
	}
	held := s.poolBytes.Load()
	if !p.fits(held, n) {
		return false
	}
	src := s.poolSource.Load()
	if src == nil || p.sourceLimit == 0 {
		return true
	}
	more := p.over(held+n) - p.over(held)
	return more <= 0 || src.shared.Load()+more <= p.sourceLimit
}

// poolJoin makes what the subscription holds count for the source of sess,
// for none when sess is nil: the subscription was created in, or moved to,
// that session, or it was deleted.
func (s *Subscription) poolJoin(sess *session) {
	p := s.pool()
	if p == nil {
		return
	}
	var src *poolSource
	if sess != nil {
		src = p.join(sess.source)
	}
	s.poolMu.Lock()
	old := s.poolSource.Swap(src)
	held := p.over(s.poolBytes.Load())
	if old != nil {
		old.shared.Add(-held)
	}
	if src != nil {
		src.shared.Add(held)
	}
	s.poolMu.Unlock()
	p.leave(old)
}

// poolUsedUp reports whether the budget, or the share of it of the source of
// the subscription, is used up.
func (s *Subscription) poolUsedUp() bool {
	p := s.pool()
	return p.usedUp() || p.usedUpBy(s.poolSource.Load())
}

// queuedBytes returns what the subscriptions hold of the budget, and the
// budget.
func (s *Server) queuedBytes() (used, limit int64) {
	if s.qpool == nil {
		return 0, 0
	}
	return s.qpool.total.Load(), s.cfg.queuedBytesLimit()
}

// admission reports whether the budget has room for a new subscription of
// sess, or for new monitored items or triggering links of its subscriptions.
// Without, refused is the limit that has none.
func (s *Server) admission(sess *session) (refused limitID, ok bool) {
	if s.qpool.usedUp() {
		return limAdmissionRejected, false
	}
	if s.qpool.sourceUsedUp(sourceOf(sess)) {
		return limAdmissionSourceRefused, false
	}
	return 0, true
}
