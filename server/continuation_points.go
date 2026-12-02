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
		n.val = func() *ua.DataValue { return DataValueFromValue(continuationPointCapability(limit())) }
		n.mu.Unlock()
	}
}

// cpEntry is a stored continuation point.
type cpEntry[T any] struct {
	owner string // the AuthenticationToken of the owning session
	req   *cpRequest[T]
	data  T
}

// cpStore holds the continuation points of a service. Continuation points
// belong to the session that created them: another session cannot use them.
// They "remain active until the Client retrieves the remaining results, the
// Client releases the ContinuationPoint or the Session is closed", and each
// session holds at most a limited number of them: "A Server shall
// automatically free ContinuationPoints from prior requests from a Session if
// they are needed to process a new request from this Session" (Part 4 §7.9).
type cpStore[T any] struct {
	mu  sync.Mutex
	cps map[string]*cpEntry[T]
	// order has the tokens of a session, the oldest first.
	order map[string][]string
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
	}
}

func (c *cpStore[T]) dropLocked(tok string, e *cpEntry[T]) {
	delete(c.cps, tok)
	o := c.order[e.owner]
	if o = slices.Delete(o, slices.Index(o, tok), slices.Index(o, tok)+1); len(o) == 0 {
		delete(c.order, e.owner)
		return
	}
	c.order[e.owner] = o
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
	// used counts the points the request stored, resumed those it took of
	// operations that go on: the place of each is kept for it, "Servers
	// shall never return Bad_NoContinuationPoints error when continuing a
	// previously halted operation" (Part 4 §7.9).
	used, resumed int
}

// begin starts a request of owner, who may hold limit points.
func (c *cpStore[T]) begin(owner string, limit int) *cpRequest[T] {
	return &cpRequest[T]{c: c, owner: owner, limit: limit}
}

// full reports whether the response uses the maximum number of points: "Once
// that happens the Server shall return a Bad_NoContinuationPoints error for
// any remaining operations" (Part 4 §7.9), which are those that begin.
func (q *cpRequest[T]) full() bool { return q.used+q.resumed >= q.limit }

// take removes and returns the point tok of the owner. It is false for an
// unknown token and for the token of another session. The operation keeps its
// place until settle.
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
	return e.data, true
}

// settle ends the place of an operation that take resumed: it is over, or
// stores its next point.
func (q *cpRequest[T]) settle() { q.resumed-- }

// store saves data for the owner and returns its token. Points of earlier
// requests of the owner make room for it, the oldest first. The caller has
// checked full, unless it continues an operation.
func (q *cpRequest[T]) store(data T) []byte {
	tok := make([]byte, 16)
	_, _ = rand.Read(tok)

	var freed []T
	c := q.c
	c.mu.Lock()
	for len(c.order[q.owner])+q.resumed >= q.limit {
		i := slices.IndexFunc(c.order[q.owner], func(t string) bool { return c.cps[t].req != q })
		if i < 0 {
			break
		}
		old := c.order[q.owner][i]
		e := c.cps[old]
		c.dropLocked(old, e)
		freed = append(freed, e.data)
	}
	q.used++
	c.cps[string(tok)] = &cpEntry[T]{owner: q.owner, req: q, data: data}
	c.order[q.owner] = append(c.order[q.owner], string(tok))
	c.mu.Unlock()
	c.free(freed)
	if len(freed) > 0 && c.evicted != nil {
		c.evicted(len(freed))
	}
	return tok
}

// releaseSession frees the points of owner.
func (c *cpStore[T]) releaseSession(owner string) {
	var freed []T
	c.mu.Lock()
	for _, tok := range c.order[owner] {
		freed = append(freed, c.cps[tok].data)
		delete(c.cps, tok)
	}
	delete(c.order, owner)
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
