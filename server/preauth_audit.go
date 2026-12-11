// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// Requests that a client makes before it has authenticated, and that the
// server audits and reports to the SessionObserver (OnRejected):
//
//   - an OpenSecureChannel request that is refused, of any security policy
//     and whatever RequestType it claims, with the AuditCertificateEventType
//     of its certificate;
//   - an OpenSecureChannel request with the security policy None that opens
//     the channel, and the end of that channel;
//   - a CreateSession on a channel with the security policy None, and an
//     ActivateSession on one that is refused for a session that was never
//     activated.
//
// Each takes a place of a budget of WithUnauthenticatedAuditRate: so many a
// second for the server, and a share of them for each source. A request that
// finds none is not audited or reported one by one: it is counted
// (LimitAuditAggregated), and a summary audit event names its kind, its
// source, how many there were and when. A channel with None that it would
// open is closed after its OpenSecureChannel response
// (LimitUnauthenticatedRefused); a session it would create counts in the
// share of its source (WithMaxSessionsPerSource).

const (
	// defaultUnauthenticatedAuditRate is how many of these requests are
	// audited one by one in a second by default.
	defaultUnauthenticatedAuditRate = 128
	// unauthenticatedAuditWindow is the second of the budget.
	unauthenticatedAuditWindow = time.Second
	// auditSummaryWindow is how long the summaries of a source collect
	// before they are reported.
	auditSummaryWindow = 10 * time.Second
	// maxAuditSummarySources is how many sources have a summary of their own
	// per kind and summary window; the others have one together.
	maxAuditSummarySources = 8
	// maxUnauthenticatedSessionRefusals is how many CreateSession and
	// ActivateSession requests may be refused on a channel with the security
	// policy None before the server closes it.
	maxUnauthenticatedSessionRefusals = 4
)

// The values of the AggregatedSource of a summary that are not an address.
const (
	// auditSourceUnknown is the source of the requests without a usable
	// remote address: they share one budget.
	auditSourceUnknown = uacp.SourceUnknown
	// auditSourceOthers is the source of a summary of the sources beyond
	// maxAuditSummarySources.
	auditSourceOthers = "others"
)

// WithUnauthenticatedAuditRate lowers how many of the requests a client makes
// before it has authenticated the server audits one by one: perSecond for
// the server, and perSource for each source. A source is an IPv4 address,
// the /64 prefix of an IPv6 address, or, for every client without a usable
// remote address, one source together. See [LimitAuditAggregated] for the
// requests, and what becomes of those beyond the rate.
//
// The default is 128 a second, and a share of max(1, perSecond/8) for each
// source. perSecond is from 1 to 128; perSource is at least 1 and below
// perSecond, or 1 when perSecond is 1. Other values are an error: the rate
// cannot be raised above the default or turned off.
func WithUnauthenticatedAuditRate(perSecond, perSource int) Option {
	return func(c *serverConfig) error {
		if perSecond < 1 || perSecond > defaultUnauthenticatedAuditRate {
			return fmt.Errorf("server: WithUnauthenticatedAuditRate: %d a second, want 1 to %d", perSecond, defaultUnauthenticatedAuditRate)
		}
		if perSource < 1 || (perSecond > 1 && perSource >= perSecond) || perSource > perSecond {
			return fmt.Errorf("server: WithUnauthenticatedAuditRate: %d a second for a source of %d, want 1 to %d", perSource, perSecond, max(1, perSecond-1))
		}
		c.unauthAuditRate, c.unauthAuditShare = perSecond, perSource
		return nil
	}
}

// unauthenticatedAuditLimits returns the rate and the share of a source of
// WithUnauthenticatedAuditRate.
func (s *serverConfig) unauthenticatedAuditLimits() (rate, share int) {
	if s.unauthAuditRate <= 0 {
		return defaultUnauthenticatedAuditRate, max(1, defaultUnauthenticatedAuditRate/8)
	}
	return s.unauthAuditRate, s.unauthAuditShare
}

// auditSource returns the source of a client at the address a: an IPv4
// address (also one mapped into IPv6), the /64 prefix of an IPv6 address,
// and auditSourceUnknown for an address that is missing or not an IP
// address.
func auditSource(a net.Addr) string { return uacp.SourceOf(a) }

// unauthKind is the kind of a request audited before authentication.
type unauthKind uint8

const (
	unauthOpenRefused unauthKind = iota // a refused OpenSecureChannel
	unauthOpenNone                      // a channel opened with None, and its end
	unauthSession                       // CreateSession or ActivateSession on a None channel
	numUnauthKinds
)

// The AggregatedKind of a summary.
var unauthKindNames = [numUnauthKinds]string{
	unauthOpenRefused: "OpenSecureChannel refused",
	unauthOpenNone:    "OpenSecureChannel None",
	unauthSession:     "Session on a None channel",
}

// The SourceName of a summary: that of the audit events it stands for.
var unauthKindSources = [numUnauthKinds]string{
	unauthOpenRefused: auditSourceOpenChannel,
	unauthOpenNone:    auditSourceOpenChannel,
	unauthSession:     auditSourceCreateSession,
}

// summaryKey is the kind and the source of a summary.
type summaryKey struct {
	kind   unauthKind
	source string
}

// auditSummary is how many requests of a kind and a source were not audited
// one by one, and from when to when.
type auditSummary struct {
	count       uint64
	sources     int // of auditSourceOthers: how many sources
	first, last time.Time
}

// unauthAudits is the budget of the requests audited before authentication,
// and the summaries of those beyond it. Its lock is a leaf: nothing is called
// with it held.
type unauthAudits struct {
	rate, share int
	// after is time.AfterFunc, a fake clock in tests.
	after func(time.Duration, func()) func() bool

	mu sync.Mutex
	// now is time.Now, a fake clock in tests (setClock).
	now func() time.Time
	// start is the start of the second of the budget, used how many places
	// it gave, bySource how many to each source.
	start    time.Time
	used     int
	bySource map[string]int
	// sums are the summaries to report, others those of the sources beyond
	// maxAuditSummarySources by kind; since is when the first came.
	sums   map[summaryKey]*auditSummary
	others [numUnauthKinds]*auditSummary
	seen   [numUnauthKinds]map[string]bool
	// stop stops the report of the summaries that is due, nil when none is.
	stop func() bool
	// closed is set by Close: no report is scheduled until Start.
	closed bool
}

// newUnauthAudits returns the budget of rate a second, share for a source.
func newUnauthAudits(rate, share int) *unauthAudits {
	return &unauthAudits{rate: rate, share: share, now: time.Now, after: func(d time.Duration, f func()) func() bool {
		return time.AfterFunc(d, f).Stop
	}}
}

// setClock makes now the clock of the budget.
func (u *unauthAudits) setClock(now func() time.Time) {
	u.mu.Lock()
	u.now = now
	u.mu.Unlock()
}

// admit takes a place for a request of kind from source. Without one it
// counts the request in the summary of the source and reports false, and
// whether the summaries have to be scheduled.
func (u *unauthAudits) admit(kind unauthKind, source string) (ok, schedule bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return true, false
	}
	now := u.now()
	if u.start.IsZero() || now.Sub(u.start) >= unauthenticatedAuditWindow || now.Before(u.start) {
		u.start, u.used = now, 0
		clear(u.bySource)
	}
	if u.used < u.rate && u.bySource[source] < u.share {
		if u.bySource == nil {
			u.bySource = make(map[string]int)
		}
		u.used++
		u.bySource[source]++
		return true, false
	}
	u.summarize(kind, source, now)
	if u.stop == nil {
		u.stop = func() bool { return false } // replaced by the caller
		return false, true
	}
	return false, false
}

// summarize counts a request of kind from source that was not audited.
// u.mu must be held.
func (u *unauthAudits) summarize(kind unauthKind, source string, now time.Time) {
	if u.sums == nil {
		u.sums = make(map[summaryKey]*auditSummary)
	}
	k := summaryKey{kind, source}
	sum := u.sums[k]
	if sum == nil {
		n := 0
		for key := range u.sums {
			if key.kind == kind {
				n++
			}
		}
		if n < maxAuditSummarySources {
			sum = &auditSummary{first: now}
			u.sums[k] = sum
		} else {
			if u.others[kind] == nil {
				u.others[kind] = &auditSummary{first: now}
				u.seen[kind] = make(map[string]bool)
			}
			sum = u.others[kind]
			// The number of sources is counted up to the rate of a window,
			// so that the map stays bounded.
			if !u.seen[kind][source] && len(u.seen[kind]) < defaultUnauthenticatedAuditRate {
				u.seen[kind][source] = true
				sum.sources++
			}
		}
	}
	sum.count++
	sum.last = now
}

// take returns the summaries to report, and forgets them.
func (u *unauthAudits) take() map[summaryKey]auditSummary {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[summaryKey]auditSummary, len(u.sums)+int(numUnauthKinds))
	for k, sum := range u.sums {
		out[k] = *sum
	}
	for kind, sum := range u.others {
		if sum != nil {
			out[summaryKey{unauthKind(kind), auditSourceOthers}] = *sum
		}
	}
	clear(u.sums)
	u.others = [numUnauthKinds]*auditSummary{}
	u.seen = [numUnauthKinds]map[string]bool{}
	u.stop = nil
	return out
}

// unauthAudit decides whether the server audits a request of kind from
// remote, which a client made before it authenticated, one by one. One that
// is not is counted (LimitAuditAggregated) and in a summary audit event that
// the server reports later. It reports true without auditing and without a
// SessionObserver: nothing is reported then.
func (s *Server) unauthAudit(kind unauthKind, source string) bool {
	if !s.auditing.Load() && s.cfg.sessionObserver == nil {
		return true
	}
	u := s.unauthBudget()
	ok, schedule := u.admit(kind, source)
	if ok {
		return true
	}
	s.limitHit(limAuditAggregated, "", 1)
	if s.auditing.Load() {
		s.auditsLost(unauthKindNames[kind], 1, true)
	}
	if schedule {
		stop := u.after(auditSummaryWindow, s.reportAuditSummaries)
		u.mu.Lock()
		switch {
		case u.closed:
			// Close came first: the summaries were reported then.
			u.mu.Unlock()
			stop()
			return false
		case u.stop != nil:
			u.stop = stop
		}
		u.mu.Unlock()
	}
	return false
}

// unauthBudget returns the budget of the server, made at the first use.
func (s *Server) unauthBudget() *unauthAudits {
	s.unauthOnce.Do(func() {
		cfg := s.cfg
		if cfg == nil {
			cfg = &serverConfig{}
		}
		s.unauth = newUnauthAudits(cfg.unauthenticatedAuditLimits())
	})
	return s.unauth
}

// reportAuditSummaries reports the summaries that collected: one audit
// event (AuditSecurityEventType) of each kind and source, in the order of
// their first request. It runs on a goroutine of the timer, or of Close.
func (s *Server) reportAuditSummaries() {
	u := s.unauthBudget()
	sums := u.take()
	keys := make([]summaryKey, 0, len(sums))
	for k := range sums {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := sums[keys[i]], sums[keys[j]]
		if !a.first.Equal(b.first) {
			return a.first.Before(b.first)
		}
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].source < keys[j].source
	})
	for _, k := range keys {
		s.emitAuditSummary(k, sums[k])
	}
	// The window ended: the next requests find the budget again.
	s.auditsRecovered()
}

// emitAuditSummary reports the summary sum of the requests of the kind and
// the source of k. It is an AuditSecurityEventType with the Status false:
// AggregatedKind names the requests, AggregatedSource their source,
// AggregatedCount how many there were, AggregatedSources how many sources
// for the source "others", and WindowStart and WindowEnd when the first and
// the last came.
func (s *Server) emitAuditSummary(k summaryKey, sum auditSummary) {
	if !s.auditing.Load() {
		// Counted only: the requests were paced for the SessionObserver.
		return
	}
	kind := unauthKindNames[k.kind]
	msg := fmt.Sprintf("%d requests (%s) from %s were not audited one by one: more than WithUnauthenticatedAuditRate allows", sum.count, kind, k.source)
	ev := s.securityAuditEvent(id.AuditSecurityEventType, unauthKindSources[k.kind], msg, ua.StatusBadResourceUnavailable,
		"System/AuditSummary", "")
	f := ev.Fields
	f["AggregatedKind"] = ua.MustVariant(kind)
	f["AggregatedSource"] = ua.MustVariant(k.source)
	f["AggregatedCount"] = ua.MustVariant(sum.count)
	f["AggregatedSources"] = ua.MustVariant(uint32(max(1, sum.sources)))
	f["WindowStart"] = ua.MustVariant(sum.first.UTC())
	f["WindowEnd"] = ua.MustVariant(sum.last.UTC())
	ev.class = classSummary
	s.emitEvent(ua.NewNumericNodeID(0, id.Server), ev, true)
}

// closeAuditSummaries reports the summaries that collected when the server
// closes.
func (s *Server) closeAuditSummaries() {
	u := s.unauthBudget()
	u.mu.Lock()
	u.closed = true
	stop := u.stop
	u.mu.Unlock()
	if stop != nil {
		stop()
		s.reportAuditSummaries()
	}
}

// refusedOnNoneChannel counts a refused CreateSession or ActivateSession on
// sc, a channel with the security policy None, and closes the channel at the
// maxUnauthenticatedSessionRefusals-th: a client that has not authenticated
// cannot have more refused on one channel.
func (s *Server) refusedOnNoneChannel(sc *uasc.SecureChannel) {
	if s.cb == nil {
		return
	}
	w := s.cb.writer(sc)
	if w == nil {
		return
	}
	if w.unauthRefusals.Add(1) == maxUnauthenticatedSessionRefusals {
		s.limitHit(limUnauthenticatedRefused, w.transport, 1)
		w.close()
	}
}

// isNoneChannel reports whether sc is a channel with the security policy
// None, as one whose policy is not known yet is.
func isNoneChannel(sc *uasc.SecureChannel) bool {
	if sc == nil {
		return false
	}
	p := sc.SecurityPolicyURI()
	return p == "" || p == ua.SecurityPolicyURINone
}

// reopenAuditSummaries lets the summaries be reported again: Start.
func (s *Server) reopenAuditSummaries() {
	u := s.unauthBudget()
	u.mu.Lock()
	u.closed = false
	u.mu.Unlock()
}
