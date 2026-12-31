// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"math"
	"slices"
	"sync"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// The default per-session continuation point limits.
const (
	defaultMaxBrowseContinuationPoints = 10
	defaultMaxQueryContinuationPoints  = 5
)

// maxHistoryContinuationPoints is the number of HistoryRead continuation
// points one session may hold, published as
// ServerCapabilities.MaxHistoryContinuationPoints (Part 5 §6.3.2).
const maxHistoryContinuationPoints = 100

// WithMaxBrowseContinuationPoints sets how many Browse continuation points
// one session may hold (Part 4 §7.9). A Browse that needs more frees those of
// earlier requests of the session, the oldest first; once its response holds
// that many, the remaining nodes of the request are
// Bad_NoContinuationPoints. The limit is published as
// ServerCapabilities.MaxBrowseContinuationPoints (Part 5 §6.3.2).
//
// The default is 10. Zero or a negative value selects the default.
func WithMaxBrowseContinuationPoints(n int) Option {
	return func(s *serverConfig) error {
		s.maxBrowseContinuationPoints = n
		return nil
	}
}

// WithMaxQueryContinuationPoints sets how many QueryFirst continuation points
// one session may hold (Part 4 §7.9). A QueryFirst that needs one more frees
// the oldest. The limit is published as
// ServerCapabilities.MaxQueryContinuationPoints (Part 5 §6.3.2).
//
// The default is 5. Zero or a negative value selects the default.
func WithMaxQueryContinuationPoints(n int) Option {
	return func(s *serverConfig) error {
		s.maxQueryContinuationPoints = n
		return nil
	}
}

// The default bounds of the memory of the Browse and Query continuation
// points.
const (
	defaultMaxContinuationPointBytesPerSession = 16 << 20
	defaultMaxContinuationPointBytes           = 128 << 20
)

// WithMaxContinuationPointBytesPerSession sets about how many bytes of memory
// the Browse continuation points of one session may hold, and as many its
// Query continuation points: a Browse point keeps the References not yet
// returned, a Query point the nodes not yet looked at and the ContentFilter.
//
// A Browse or QueryFirst whose new point does not fit frees those of earlier
// requests of the session, the oldest first, as for the number of points
// (Part 4 §7.9). When that is not enough, nothing is freed: the Browse
// operation is Bad_NoContinuationPoints, "all continuation points have been
// allocated" (Part 4 Table 179), and the QueryFirst is Bad_OutOfMemory, "Not
// enough memory to complete the operation" (Part 4 Table 178). The other
// operations of the Browse go on. A BrowseNext or QueryNext is never refused:
// its new point holds less than the one it continues.
//
// The default is 16 MiB, the References of a node with about 200000 of them.
// Zero or a negative value selects the default.
func WithMaxContinuationPointBytesPerSession(n int) Option {
	return func(s *serverConfig) error {
		s.maxContinuationPointBytesSession = n
		return nil
	}
}

// WithMaxContinuationPointBytes sets about how many bytes of memory the Browse
// and Query continuation points of all sessions may hold together. A new point
// that does not fit frees those of earlier requests of its own session only,
// as WithMaxContinuationPointBytesPerSession describes, and is refused as
// there when that is not enough.
//
// The default is 128 MiB. Zero or a negative value selects the default.
func WithMaxContinuationPointBytes(n int) Option {
	return func(s *serverConfig) error {
		s.maxContinuationPointBytes = n
		return nil
	}
}

func (s *serverConfig) continuationPointBytesPerSession() int64 {
	return int64(limitOrDefault(s.maxContinuationPointBytesSession, defaultMaxContinuationPointBytesPerSession))
}

func (s *serverConfig) continuationPointBytes() int64 {
	return int64(limitOrDefault(s.maxContinuationPointBytes, defaultMaxContinuationPointBytes))
}

func (s *serverConfig) browseContinuationPointLimit() int {
	return limitOrDefault(s.maxBrowseContinuationPoints, defaultMaxBrowseContinuationPoints)
}

func (s *serverConfig) queryContinuationPointLimit() int {
	return limitOrDefault(s.maxQueryContinuationPoints, defaultMaxQueryContinuationPoints)
}

// continuationPointCapability returns a limit as the UInt16 of its
// ServerCapabilities variable (Part 5 §6.3.2 declares MaxBrowseContinuationPoints
// and MaxQueryContinuationPoints UInt16); a larger limit is published as
// the largest UInt16, which a client that keeps to it never exceeds.
func continuationPointCapability(n int) uint16 {
	if n >= math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(n)
}

// bindContinuationPointCapabilities serves the continuation point limits
// from their ServerCapabilities variables (Part 5 §6.3.2).
func (s *Server) bindContinuationPointCapabilities() {
	for _, c := range []struct {
		nodeID uint32
		limit  func() int
	}{
		{id.ServerServerCapabilitiesMaxBrowseContinuationPoints, s.cfg.browseContinuationPointLimit},
		{id.ServerServerCapabilitiesMaxQueryContinuationPoints, s.cfg.queryContinuationPointLimit},
		{id.ServerServerCapabilitiesMaxHistoryContinuationPoints, func() int { return maxHistoryContinuationPoints }},
	} {
		n := s.ownNode(c.nodeID)
		if n == nil {
			continue
		}
		limit := c.limit
		n.mu.Lock()
		n.setValueFuncLocked(func() *ua.DataValue { return DataValueFromValue(continuationPointCapability(limit())) }, n.appVal)
		n.mu.Unlock()
	}
}

// cpMemory is what the continuation points of several stores hold together,
// in bytes, and of it those of the sessions of each source.
type cpMemory struct {
	mu       sync.Mutex
	used     int64
	bySource map[string]int64
}

// addLocked adds n, which may be negative, to the bytes held, for source.
// m.mu is held.
func (m *cpMemory) addLocked(source string, n int64) {
	m.used += n
	switch held := m.bySource[source] + n; {
	case held == 0:
		delete(m.bySource, source)
	case m.bySource == nil:
		m.bySource = map[string]int64{source: held}
	default:
		m.bySource[source] = held
	}
}

// cpEntry is a stored continuation point.
type cpEntry[T any] struct {
	owner string // the AuthenticationToken of the owning session
	req   *cpRequest[T]
	data  T
	// size is about how many bytes data holds, charged to the owner and to
	// mem, nil when the store has no common budget.
	size   int64
	mem    *cpMemory
	source string // whose bytes of mem they are
}

// cpStore holds the continuation points of a service. Continuation points
// belong to the session that created them: another session cannot use them.
// They "remain active until the Client retrieves the remaining results, the
// Client releases the ContinuationPoint or the Session is closed", and each
// session holds at most a limited number of them: "A Server shall
// automatically free ContinuationPoints from prior requests from a Session if
// they are needed to process a new request from this Session" (Part 4 §7.9).
// The same holds for the bytes they keep.
type cpStore[T any] struct {
	mu  sync.Mutex
	cps map[string]*cpEntry[T]
	// order has the tokens of a session, the oldest first.
	order map[string][]string
	// bytes has the size of the points of a session.
	bytes map[string]int64
	// onFree is told about the points that are freed without being used.
	onFree func(T)
	// evicted is told how many points of earlier requests a new one freed,
	// without c.mu.
	evicted func(n int)
}

func newCPStore[T any]() *cpStore[T] {
	return &cpStore[T]{
		cps:   make(map[string]*cpEntry[T]),
		order: make(map[string][]string),
		bytes: make(map[string]int64),
	}
}

// dropLocked removes the point tok. Its bytes stay charged to e.mem.
func (c *cpStore[T]) dropLocked(tok string, e *cpEntry[T]) {
	delete(c.cps, tok)
	if c.bytes[e.owner] -= e.size; c.bytes[e.owner] == 0 {
		delete(c.bytes, e.owner)
	}
	o := c.order[e.owner]
	if o = slices.Delete(o, slices.Index(o, tok), slices.Index(o, tok)+1); len(o) == 0 {
		delete(c.order, e.owner)
		return
	}
	c.order[e.owner] = o
}

// usedBytes returns the bytes held. mu is a leaf lock: it is never held
// while a limit is counted.
func (m *cpMemory) usedBytes() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.used
}

// release gives n bytes of source back to m, which may be nil.
func (m *cpMemory) release(source string, n int64) {
	if m == nil || n == 0 {
		return
	}
	m.mu.Lock()
	m.addLocked(source, -n)
	m.mu.Unlock()
}

func (c *cpStore[T]) free(points []T) {
	if c.onFree == nil {
		return
	}
	for _, p := range points {
		c.onFree(p)
	}
}

// cpRequest is the use one request of a session makes of a cpStore. It is
// used by one goroutine.
type cpRequest[T any] struct {
	c     *cpStore[T]
	owner string
	limit int
	// bytes is how many bytes the points of the owner may hold in the store,
	// and total how many those of all owners may hold in mem; zero and nil
	// for no limit.
	bytes, total int64
	mem          *cpMemory
	// source is the source of the session of the owner, share how many bytes
	// of mem its sessions may hold together, zero for no share. sourceFull
	// is set when the share refused the last point.
	source     string
	share      int64
	sourceFull bool
	// used counts the points the request stored, resumed those it took of
	// operations that go on: the place of each is kept for it, "Servers
	// shall never return Bad_NoContinuationPoints error when continuing a
	// previously halted operation" (Part 4 §7.9).
	used, resumed int
	// held is what the points it took held: it stays charged to mem for
	// their next points until done.
	held int64
}

// begin starts a request of owner, who may hold limit points.
func (c *cpStore[T]) begin(owner string, limit int) *cpRequest[T] {
	return &cpRequest[T]{c: c, owner: owner, limit: limit}
}

// bounded limits the bytes of the points: those of the owner to bytes, those
// of all the owners of mem to total. A bounded request that takes points
// ends with done.
func (q *cpRequest[T]) bounded(mem *cpMemory, bytes, total int64) *cpRequest[T] {
	q.mem, q.bytes, q.total = mem, bytes, total
	return q
}

// ofSource limits the bytes of mem that the sessions of source hold together
// to share (WithMaxContinuationPointBytesPerSource).
func (q *cpRequest[T]) ofSource(source string, share int64) *cpRequest[T] {
	q.source, q.share = source, share
	return q
}

// refusal is the limit that refused the last point (store).
func (q *cpRequest[T]) refusal() limitID {
	if q.sourceFull {
		return limContinuationPointSourceRefused
	}
	return limContinuationPointRejected
}

// full reports whether the response uses the maximum number of points: "Once
// that happens the Server shall return a Bad_NoContinuationPoints error for
// any remaining operations" (Part 4 §7.9), which are those that begin.
func (q *cpRequest[T]) full() bool { return q.used+q.resumed >= q.limit }

// take removes and returns the point tok of the owner. It is false for an
// unknown token and for the token of another session. The operation keeps its
// place until settle, and the request the bytes of the point until done.
func (q *cpRequest[T]) take(tok []byte) (T, bool) {
	var zero T
	q.c.mu.Lock()
	defer q.c.mu.Unlock()
	e, ok := q.c.cps[string(tok)]
	if !ok || e.owner != q.owner {
		return zero, false
	}
	q.c.dropLocked(string(tok), e)
	q.resumed++
	if e.mem != nil && e.mem == q.mem {
		q.held += e.size
	} else {
		e.mem.release(e.source, e.size)
	}
	return e.data, true
}

// settle ends the place of an operation that take resumed: it is over, or
// stores its next point.
func (q *cpRequest[T]) settle() { q.resumed-- }

// done gives back the bytes of the points the request took that no next point
// uses.
func (q *cpRequest[T]) done() {
	q.mem.release(q.source, q.held)
	q.held = 0
}

// store saves data, which holds about size bytes, for the owner and returns
// its token. Points of earlier requests of the owner make room for it, the
// oldest first. The caller has checked full.
//
// The point is refused, and none is freed, when it does not fit the byte
// limits even without the points of earlier requests.
func (q *cpRequest[T]) store(data T, size int64) ([]byte, bool) {
	return q.put(data, size, false)
}

// storeNext is store for an operation that goes on, which is never refused:
// the bytes of the point it took make room first.
func (q *cpRequest[T]) storeNext(data T, size int64) []byte {
	tok, _ := q.put(data, size, true)
	return tok
}

func (q *cpRequest[T]) put(data T, size int64, next bool) ([]byte, bool) {
	c := q.c
	c.mu.Lock()
	if q.mem != nil {
		q.mem.mu.Lock()
		// The bytes the request holds make room, with no moment in which
		// another session could take them.
		q.mem.addLocked(q.source, -q.held)
		q.held = 0
	}
	if !next && !q.fitsLocked(size) {
		if q.mem != nil {
			q.mem.mu.Unlock()
		}
		c.mu.Unlock()
		return nil, false
	}
	var freed []T
	for len(c.order[q.owner])+q.resumed >= q.limit || q.overLocked(size, 0) {
		i := slices.IndexFunc(c.order[q.owner], func(t string) bool { return c.cps[t].req != q })
		if i < 0 {
			break
		}
		old := c.order[q.owner][i]
		e := c.cps[old]
		c.dropLocked(old, e)
		if e.mem != nil {
			e.mem.addLocked(e.source, -e.size)
		}
		freed = append(freed, e.data)
	}
	tok := make([]byte, 16)
	_, _ = rand.Read(tok)
	q.used++
	c.cps[string(tok)] = &cpEntry[T]{owner: q.owner, req: q, data: data, size: size, mem: q.mem, source: q.source}
	c.order[q.owner] = append(c.order[q.owner], string(tok))
	c.bytes[q.owner] += size
	if q.mem != nil {
		q.mem.addLocked(q.source, size)
		q.mem.mu.Unlock()
	}
	c.mu.Unlock()
	c.free(freed)
	if len(freed) > 0 && c.evicted != nil {
		c.evicted(len(freed))
	}
	return tok, true
}

// overLocked reports whether size more bytes are beyond a limit once free
// bytes of the points of the owner are freed.
func (q *cpRequest[T]) overLocked(size, free int64) bool {
	if q.bytes > 0 && q.c.bytes[q.owner]-free+size > q.bytes {
		return true
	}
	if q.mem == nil {
		return false
	}
	return q.total > 0 && q.mem.used-free+size > q.total || q.overShareLocked(size, free)
}

// overShareLocked is overLocked for the share of the source.
func (q *cpRequest[T]) overShareLocked(size, free int64) bool {
	return q.mem != nil && q.share > 0 && q.mem.bySource[q.source]-free+size > q.share
}

// fitsLocked reports whether size more bytes fit the limits once the points
// of earlier requests of the owner are freed.
func (q *cpRequest[T]) fitsLocked(size int64) bool {
	var free int64
	for _, t := range q.c.order[q.owner] {
		if e := q.c.cps[t]; e.req != q {
			free += e.size
		}
	}
	if !q.overLocked(size, free) {
		return true
	}
	// The share alone refused it when the other limits had room.
	share := q.share
	q.share = 0
	q.sourceFull = !q.overLocked(size, free)
	q.share = share
	return false
}

// releaseSession frees the points of owner.
func (c *cpStore[T]) releaseSession(owner string) {
	var freed []T
	c.mu.Lock()
	for _, tok := range c.order[owner] {
		e := c.cps[tok]
		e.mem.release(e.source, e.size)
		freed = append(freed, e.data)
		delete(c.cps, tok)
	}
	delete(c.order, owner)
	delete(c.bytes, owner)
	c.mu.Unlock()
	c.free(freed)
}

// len returns the number of stored continuation points.
func (c *cpStore[T]) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.cps)
}

// cpEvicted counts n continuation points freed to make room for new ones.
func (s *Server) cpEvicted(n int) { s.limitHit(limContinuationPointEvicted, "", n) }

// sessionKey is the owner key of the continuation points of sess.
func sessionKey(sess *session) string {
	if sess == nil || sess.AuthTokenID == nil {
		return ""
	}
	return sess.AuthTokenID.String()
}
