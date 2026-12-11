// SPDX-License-Identifier: MIT

package server

import (
	"maps"
	"strconv"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The capacity of the audit records (Part 4 §6.5) has three parts
// (docs/design/callback-isolation.md §7.3):
//
//   - the lifecycle part: the audits of the end of a channel or a session.
//     Channels and sessions are bounded by the limits of the server, so are
//     these audits; they never wait and the journal never drops them for
//     its bound of the events;
//   - the request part: a request of an audited service reserves its audit
//     records at the in-flight admission (auditReservation,
//     WithMaxAuditsInFlight), with back pressure, never refusal. The records
//     it generates are never dropped for the bound of the events;
//   - the boundary part: what fails before admission (preauth_audit.go). Its
//     budget is bounded; what exceeds it is counted per class and
//     summarised, and the auditing state of the server says so.

// sessionServiceAudits is what a session service reserves: the request and
// the certificate subtypes of AuditCreateSessionEventType and
// AuditActivateSessionEventType (Part 4 §6.5.6).
const sessionServiceAudits = 4

// auditClassShutdown is the class of the audits that Close could not
// deliver within its bound.
const auditClassShutdown = "shutdown"

// auditReservation returns the audit records req may generate: one per
// operation of the services the server audits, the request, and the
// certificate audits of the session services. Other services reserve none.
func auditReservation(req ua.Request) int64 {
	switch r := req.(type) {
	case *ua.WriteRequest:
		return int64(len(r.NodesToWrite)) + 1
	case *ua.CallRequest:
		// A method of a Condition audits each event type of its contract,
		// two at most; push management its call and the certificates.
		return 2*int64(len(r.MethodsToCall)) + 1
	case *ua.HistoryUpdateRequest:
		return int64(len(r.HistoryUpdateDetails)) + 1
	case *ua.AddNodesRequest:
		return int64(len(r.NodesToAdd)) + 1
	case *ua.AddReferencesRequest:
		return int64(len(r.ReferencesToAdd)) + 1
	case *ua.DeleteNodesRequest:
		return int64(len(r.NodesToDelete)) + 1
	case *ua.DeleteReferencesRequest:
		return int64(len(r.ReferencesToDelete)) + 1
	case *ua.TransferSubscriptionsRequest:
		return int64(len(r.SubscriptionIDs)) + 1
	case *ua.CreateSessionRequest, *ua.ActivateSessionRequest, *ua.CloseSessionRequest, *ua.CancelRequest:
		return sessionServiceAudits
	}
	return 0
}

// AuditingState says whether the server generated every audit that OPC
// 10000-4 §6.5 requires.
type AuditingState string

const (
	// AuditingComplete: every mandatory audit was generated.
	AuditingComplete AuditingState = "complete"
	// AuditingDegraded: the budget of the requests that fail before they are
	// admitted (WithUnauthenticatedAuditRate) is exhausted, and those
	// requests are counted instead of audited one by one.
	AuditingDegraded AuditingState = "degraded"
	// AuditingLost: mandatory audits were not generated one by one. Lost
	// says how many of each class. A summary audit event
	// (AuditSecurityEventType, SourceName System/AuditSummary) counts the
	// requests that failed before admission, but a summary is not the
	// audit of each (OPC 10000-4 §6.5), so they count as lost, from the
	// request on, and the state never returns to complete. Under a
	// sustained flood the state is degraded during each window of the
	// summaries and lost after it.
	AuditingLost AuditingState = "lost"
)

// AuditingStatus is the auditing state of a server ([Server.AuditingStatus]).
type AuditingStatus struct {
	State AuditingState
	// Lost counts the mandatory audits that were not generated, by class
	// (the AggregatedKind of their summary, "shutdown" for those that Close
	// could not deliver). It never resets while the server lives.
	Lost map[string]uint64
	// First and Last are when the first and the last of them were not
	// generated; zero without any.
	First, Last time.Time
}

// auditingStatus is the auditing state of a server.
type auditingStatus struct {
	mu       sync.Mutex
	degraded bool
	lost     map[string]uint64
	first    time.Time
	last     time.Time
}

// stateLocked returns the state. The caller holds a.mu.
func (a *auditingStatus) stateLocked() AuditingState {
	switch {
	case a.degraded:
		return AuditingDegraded
	case len(a.lost) > 0:
		return AuditingLost
	}
	return AuditingComplete
}

// AuditingStatus returns the auditing state of the server: whether every
// mandatory audit was generated (OPC 10000-4 §6.5) and, if not, how many of
// each class were not. Each change of the state is reported to the
// SecurityObserver ([SecurityAuditing]) and logged as an error.
func (s *Server) AuditingStatus() AuditingStatus {
	a := &s.auditState
	a.mu.Lock()
	defer a.mu.Unlock()
	return AuditingStatus{State: a.stateLocked(), Lost: maps.Clone(a.lost), First: a.first, Last: a.last}
}

// auditsLost records n mandatory audits of class that were not generated
// one by one. degrade marks the budget of the requests that fail before
// admission as exhausted: those are being counted (AuditingDegraded) until
// auditsRecovered. Without degrade the degraded state stays as it is.
func (s *Server) auditsLost(class string, n uint64, degrade bool) {
	if n == 0 && !degrade {
		return
	}
	now := s.now() // the clock may be the application's: not under a.mu
	a := &s.auditState
	a.mu.Lock()
	before := a.stateLocked()
	if n > 0 {
		if a.lost == nil {
			a.lost = map[string]uint64{}
		}
		a.lost[class] += n
		if a.first.IsZero() {
			a.first = now
		}
		a.last = now
	}
	if degrade {
		a.degraded = true
	}
	total, changed := s.reportAuditingLocked(before)
	a.mu.Unlock()
	if changed != "" {
		s.logAuditing(before, changed, total)
	}
}

// auditsRecovered ends the degraded state: the budget has room again.
func (s *Server) auditsRecovered() {
	a := &s.auditState
	a.mu.Lock()
	before := a.stateLocked()
	a.degraded = false
	total, changed := s.reportAuditingLocked(before)
	a.mu.Unlock()
	if changed != "" {
		s.logAuditing(before, changed, total)
	}
}

// reportAuditingLocked reports a change of the state from before, if any:
// the SecurityAuditing event, queued under a.mu so the events of the
// changes are in their order (the queue never blocks and runs no code of
// the application). It returns the new state, "" without a change, and the
// audits lost. The caller holds s.auditState.mu.
func (s *Server) reportAuditingLocked(before AuditingState) (total uint64, changed AuditingState) {
	a := &s.auditState
	after := a.stateLocked()
	if after == before {
		return 0, ""
	}
	for _, n := range a.lost {
		total += n
	}
	if s.secq != nil {
		detail := map[string]string{"previous": string(before)}
		for k, n := range a.lost {
			detail["lost:"+k] = strconv.FormatUint(n, 10)
		}
		s.security(SecurityEvent{Kind: SecurityAuditing, Status: auditingStatusCode(after),
			Service: "Auditing", Reason: string(after), Detail: detail})
	}
	return total, after
}

// logAuditing logs a change of the auditing state, after a.mu: the logger is
// the application's.
func (s *Server) logAuditing(before, after AuditingState, total uint64) {
	s.cfg.logger.Error("auditing state changed: mandatory audits are not all generated",
		"state", string(after), "previous", string(before), "lost", total)
}

// auditingStatusCode is the Status of a SecurityAuditing event.
func auditingStatusCode(st AuditingState) ua.StatusCode {
	if st == AuditingComplete {
		return ua.StatusOK
	}
	return ua.StatusBadResourceUnavailable
}
